//! Checks that a server is the one with the expected identity. No certificate
//! authority and no host name is trusted. The library that rustls itself uses does
//! all of the parsing and all of the signature checks.

use crate::TestError;
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
    version::TLS13,
};
use sha2::{Digest, Sha256};
use std::{io, sync::Arc};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert, aws_lc_rs::ED25519};

pub(super) const ALPN: &[u8] = b"smp/1";

/// The specification allows only Ed25519. A server can also be set up with Ed448, but
/// rustls has no code that checks it.
const ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ED25519],
    mapping: &[(SignatureScheme::ED25519, &[ED25519])],
};

/// TLS 1.3 with one cipher and one key exchange, as SimpleX requires. It never
/// resumes an earlier session, which would link two connections.
pub(super) fn settings(identity: [u8; 32]) -> Result<ClientConfig, TestError> {
    let provider = CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        signature_verification_algorithms: ALGORITHMS,
        ..aws_lc_rs::default_provider()
    };
    let mut settings = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| TestError::Protocol("our TLS settings are wrong"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ExpectedServer(identity)))
        .with_no_client_auth();
    settings.alpn_protocols = vec![ALPN.to_vec()];
    settings.resumption = Resumption::disabled();
    // The name would tell anyone on the way which server this is.
    settings.enable_sni = false;
    Ok(settings)
}

/// What a failed handshake means.
pub(super) fn why_no_tls(error: &io::Error) -> TestError {
    let error = error.get_ref().and_then(|error| error.downcast_ref());
    match error {
        // An impostor can cause these two as well, with a certificate that it dated so.
        Some(rustls::Error::InvalidCertificate(CertificateError::Expired)) => TestError::Protocol(
            "a certificate has expired, or this computer's clock is wrong, \
             so we cannot tell whether this is the expected server",
        ),
        Some(rustls::Error::InvalidCertificate(CertificateError::NotValidYet)) => {
            TestError::Protocol(
                "a certificate is not valid yet, or this computer's clock is wrong, \
                 so we cannot tell whether this is the expected server",
            )
        }
        Some(rustls::Error::InvalidCertificate(_)) => TestError::Identity,
        // This is what a server with Ed448 certificates gives.
        Some(rustls::Error::AlertReceived(AlertDescription::HandshakeFailure)) => {
            TestError::Protocol("the server refused our TLS settings; it may use Ed448")
        }
        Some(_) => TestError::Protocol("the TLS greeting failed"),
        None => TestError::Closed,
    }
}

#[derive(Debug)]
struct ExpectedServer([u8; 32]);

impl ServerCertVerifier for ExpectedServer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        above: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        check_chain(&self.0, leaf, above, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _leaf: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("only TLS 1.3 is allowed".to_owned()))
    }

    /// The server holds the key of `leaf`. Without this check, anyone could show a
    /// copy of the right chain.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, leaf, signature, &ALGORITHMS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ALGORITHMS.supported_schemes()
    }
}

/// `above` is what the server sent after `leaf`. Every certificate must be signed by
/// the next one, and the server's offline certificate must have the identity. The dates
/// of the last certificate are not checked, because the library takes it as given. That
/// is the offline certificate, except in a chain of four.
fn check_chain(
    identity: &[u8; 32],
    leaf: &CertificateDer<'_>,
    above: &[CertificateDer<'_>],
    now: UnixTime,
) -> Result<(), CertificateError> {
    let refused = || CertificateError::ApplicationVerificationFailure;
    // The offline certificate is the last one, except in a chain of four. There
    // the certificate of an operator with several servers comes after it.
    let offline = match above {
        [offline] | [_, offline] | [_, offline, _] => offline,
        _ => return Err(refused()),
    };
    if Sha256::digest(offline).as_slice() != identity {
        return Err(refused());
    }
    let (last, middle) = above.split_last().ok_or_else(refused)?;
    let anchor = anchor_from_trusted_cert(last).map_err(|_| refused())?;
    // The library may leave out a certificate that it does not need. We do not.
    let uses_every_one = |path: &webpki::VerifiedPath<'_>| {
        let used = path.intermediate_certificates().map(|used| used.der());
        used.eq(middle.iter().cloned())
            .then_some(())
            .ok_or(webpki::Error::UnknownIssuer)
    };
    EndEntityCert::try_from(leaf)
        .map_err(|_| refused())?
        .verify_for_usage(
            &[ED25519],
            &[anchor],
            middle,
            now,
            KeyUsage::server_auth(),
            None,
            Some(&uses_every_one),
        )
        .map(|_| ())
        .map_err(|error| match error {
            webpki::Error::CertExpired { .. } => CertificateError::Expired,
            webpki::Error::CertNotValidYet { .. } => CertificateError::NotValidYet,
            _ => refused(),
        })
}
