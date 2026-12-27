#![forbid(unsafe_code)]

//! Provider-neutral one-shot HPKE protection for capability join requests.

use std::{error::Error, fmt};

use aws_lc_rs::agreement;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use mls_rs_core::crypto::{
    CipherSuite, CipherSuiteProvider, CryptoProvider, HpkeContextR, HpkeContextS, HpkePsk,
    HpkePublicKey, HpkeSecretKey,
};
use mls_rs_crypto_awslc::{AwsLcAead, AwsLcCryptoProvider, AwsLcHkdf, EcdhKem, dhkem};
use mls_rs_crypto_hpke::hpke::Hpke;
use session_protocol::{
    CapabilityInvitationClaims, CapabilityInvitationV2Claims, CapabilityJoinRequest,
    MAX_SIGNED_INVITATION_BYTES, ProtectedJoinRequest, SecretCapability,
    SignedCapabilityInvitationV2, TransportProfile,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const HPKE_KEY_BYTES: usize = 32;
const PSK_ID_DOMAIN: &[u8] = b"session-chat/invitation-capability-psk/v1\0";
const INFO_DOMAIN: &[u8] = b"session-chat/join-request-hpke/v1\0";

type AwsLcHpke = Hpke<EcdhKem, AwsLcHkdf, AwsLcAead>;

/// Coarse failures exposed by the join-protection boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinProtectionError {
    /// A bounded protocol value could not fit the selected profile.
    InputTooLarge,
    /// The provider, key, authentication context, or canonical input was rejected.
    Rejected,
}

impl fmt::Display for JoinProtectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => formatter.write_str("join-protection input exceeds its bound"),
            Self::Rejected => formatter.write_str("join-protection operation rejected"),
        }
    }
}

impl Error for JoinProtectionError {}

/// Provider-neutral owned bytes for one invitation-scoped X25519 private key.
pub struct InvitationHpkePrivateKey([u8; HPKE_KEY_BYTES]);

impl InvitationHpkePrivateKey {
    fn from_bytes(bytes: [u8; HPKE_KEY_BYTES]) -> Result<Self, JoinProtectionError> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(JoinProtectionError::Rejected);
        }
        Ok(Self(bytes))
    }

    /// Copies the key into the provider's owned representation for one call.
    ///
    /// The copy is a heap allocation this crate cannot scrub itself, so it is
    /// only safe because `HpkeSecretKey` clears its own buffer on drop. That
    /// upstream guarantee is asserted below rather than assumed.
    fn provider_key(&self) -> HpkeSecretKey {
        HpkeSecretKey::from(self.0.to_vec())
    }
}

/// Fails to compile if the provider's secret-key type stops scrubbing itself.
///
/// `provider_key` and `generate_invitation_key` both hand raw invitation
/// private-key bytes to `mls_rs_core::crypto::HpkeSecretKey`. If a dependency
/// update removed its `ZeroizeOnDrop`, those copies would be freed unscrubbed
/// and this crate's own zeroizing `Drop` would protect nothing.
const fn assert_provider_secret_key_scrubs_itself<T: ZeroizeOnDrop>() {}
const _: () = assert_provider_secret_key_scrubs_itself::<HpkeSecretKey>();

/// Owned, zeroizing transfer object for one private key loaded from protected storage.
///
/// This value is intentionally neither cloneable nor formattable and is consumed by restore.
pub struct StoredInvitationHpkePrivateKey(InvitationHpkePrivateKey);

impl StoredInvitationHpkePrivateKey {
    /// Moves an exact fixed-width value from a protected storage implementation.
    pub fn from_bytes(
        mut bytes: Zeroizing<[u8; HPKE_KEY_BYTES]>,
    ) -> Result<Self, JoinProtectionError> {
        let bytes = std::mem::take(&mut *bytes);
        InvitationHpkePrivateKey::from_bytes(bytes).map(Self)
    }
}

/// Ephemeral, non-cloneable view provided only to an opening-context persistence sink.
pub struct InvitationHpkePrivateKeyStorageRef<'a>(&'a InvitationHpkePrivateKey);

impl InvitationHpkePrivateKeyStorageRef<'_> {
    /// Writes the key through one unit-returning protected-storage operation.
    pub fn persist_with<E>(
        self,
        persist: impl FnOnce(&[u8; HPKE_KEY_BYTES]) -> Result<(), E>,
    ) -> Result<(), E> {
        persist(&self.0.0)
    }
}

/// Protected-storage consumer for one exact signed invitation and private key.
pub trait InvitationOpeningContextSink {
    /// Storage-specific failure returned without exposing private material.
    type Error;

    /// Persists the canonical invitation and matching key as one storage operation.
    fn persist_opening_context(
        &mut self,
        invitation: &SignedCapabilityInvitationV2,
        canonical_invitation: &[u8],
        private_key: InvitationHpkePrivateKeyStorageRef<'_>,
    ) -> Result<(), Self::Error>;
}

/// Failure while projecting a generated opening context into protected storage.
#[derive(Debug)]
pub enum InvitationOpeningContextPersistenceError<E> {
    /// Canonical encoding or a protocol bound failed.
    Protection(JoinProtectionError),
    /// The protected-storage sink rejected or failed the write.
    Storage(E),
}

impl Drop for InvitationHpkePrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A fresh invitation key pair whose private half is neither cloneable nor formattable.
pub struct GeneratedInvitationHpkeKey {
    private_key: InvitationHpkePrivateKey,
    public_key: [u8; HPKE_KEY_BYTES],
}

/// A complete fresh invitation-v2 context created by one reviewed provider API.
pub struct GeneratedCapabilityInvitationV2 {
    host_signature: Option<[u8; 64]>,
    invitation: SignedCapabilityInvitationV2,
    private_key: InvitationHpkePrivateKey,
}

impl GeneratedCapabilityInvitationV2 {
    /// Optional public handoff signature. Only fresh, host-bound issuance creates one.
    #[must_use]
    pub const fn host_signature(&self) -> Option<[u8; 64]> {
        self.host_signature
    }

    /// Borrows the signed bearer invitation for encoding and request protection.
    #[must_use]
    pub const fn invitation(&self) -> &SignedCapabilityInvitationV2 {
        &self.invitation
    }

    /// Borrows the invitation-owned HPKE private key for opening one request.
    #[must_use]
    pub const fn private_key(&self) -> &InvitationHpkePrivateKey {
        &self.private_key
    }

    /// Projects the exact bounded fields into one protected-storage sink.
    pub fn persist_opening_context<S: InvitationOpeningContextSink>(
        &self,
        sink: &mut S,
    ) -> Result<(), InvitationOpeningContextPersistenceError<S::Error>> {
        if self.invitation.transport_profile() != TransportProfile::LocalMemory {
            return Err(InvitationOpeningContextPersistenceError::Protection(
                JoinProtectionError::Rejected,
            ));
        }
        let invitation = Zeroizing::new(self.invitation.encode_canonical().map_err(|error| {
            InvitationOpeningContextPersistenceError::Protection(protocol_error(error))
        })?);
        if invitation.len() > MAX_SIGNED_INVITATION_BYTES {
            return Err(InvitationOpeningContextPersistenceError::Protection(
                JoinProtectionError::InputTooLarge,
            ));
        }
        sink.persist_opening_context(
            &self.invitation,
            invitation.as_slice(),
            InvitationHpkePrivateKeyStorageRef(&self.private_key),
        )
        .map_err(InvitationOpeningContextPersistenceError::Storage)
    }
}

/// A canonically decoded request authenticated by one successful HPKE PSK open.
///
/// Construction is restricted to [`InvitationJoinProtector`]
/// implementations. The value is intentionally non-`Clone` and non-`Debug` so
/// downstream admission can require cryptographic provenance without accepting
/// a separately constructed [`CapabilityJoinRequest`].
pub struct OpenedCapabilityJoinRequest {
    request: CapabilityJoinRequest,
    invitation_signature: [u8; 64],
}

impl OpenedCapabilityJoinRequest {
    /// Borrows the exact canonical request recovered from HPKE plaintext.
    #[must_use]
    pub const fn request(&self) -> &CapabilityJoinRequest {
        &self.request
    }

    /// Returns the exact signed invitation instance used for this HPKE open.
    #[must_use]
    pub const fn invitation_signature(&self) -> &[u8; 64] {
        &self.invitation_signature
    }

    /// Moves the exact authenticated request into the next one-shot boundary.
    #[must_use]
    pub fn into_request(self) -> CapabilityJoinRequest {
        self.request
    }
}

impl GeneratedInvitationHpkeKey {
    /// Returns the exact X25519 public key for signed invitation v2.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; HPKE_KEY_BYTES] {
        &self.public_key
    }

    /// Moves the private key into invitation-owned protected state.
    #[must_use]
    pub fn into_private_key(self) -> InvitationHpkePrivateKey {
        self.private_key
    }
}

/// Provider-neutral one-shot protection for the exact ADR 0014 join profile.
pub trait InvitationJoinProtector {
    /// Generates and signs every random field in one invitation-v2 context.
    fn generate_capability_invitation(
        &self,
        issued_at_unix_seconds: u64,
        expires_at_unix_seconds: u64,
    ) -> Result<GeneratedCapabilityInvitationV2, JoinProtectionError>;

    /// Restores and revalidates one exact invitation opening context from protected storage.
    fn restore_capability_invitation(
        &self,
        canonical_invitation: &[u8],
        private_key: StoredInvitationHpkePrivateKey,
    ) -> Result<GeneratedCapabilityInvitationV2, JoinProtectionError>;

    /// Generates a fresh invitation-scoped X25519 key pair.
    fn generate_invitation_key(&self) -> Result<GeneratedInvitationHpkeKey, JoinProtectionError>;

    /// Seals one canonical inner request using the invitation capability as HPKE PSK.
    fn seal_capability_request(
        &self,
        invitation: &SignedCapabilityInvitationV2,
        request: &CapabilityJoinRequest,
    ) -> Result<ProtectedJoinRequest, JoinProtectionError>;

    /// Opens and canonically decodes one request under the exact signed context.
    fn open_capability_request(
        &self,
        private_key: &InvitationHpkePrivateKey,
        invitation: &SignedCapabilityInvitationV2,
        protected: &ProtectedJoinRequest,
    ) -> Result<OpenedCapabilityJoinRequest, JoinProtectionError>;
}

/// AWS-LC implementation of the fixed RFC 9180 PSK profile from ADR 0014.
#[derive(Clone, Copy, Default)]
pub struct AwsLcInvitationJoinProtector {
    handoff_host: Option<[u8; 32]>,
}

fn host_binding(host: &[u8; 32], invitation: &SignedCapabilityInvitationV2) -> Vec<u8> {
    [
        b"session-chat/invitation-host/v1\0".as_slice(),
        host,
        invitation.signature(),
    ]
    .concat()
}

/// Strictly verifies the additional local handoff signature against a verified
/// descriptor. This does not authenticate the sender or authorize membership.
pub fn verify_invitation_host(
    invitation: &SignedCapabilityInvitationV2,
    host: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), JoinProtectionError> {
    if invitation.transport_profile() != TransportProfile::LocalMemory {
        return Err(JoinProtectionError::Rejected);
    }
    VerifyingKey::from_bytes(invitation.inviter_verifying_key())
        .and_then(|key| {
            key.verify_strict(
                &host_binding(host, invitation),
                &Signature::from_bytes(signature),
            )
        })
        .map_err(|_| JoinProtectionError::Rejected)
}

impl AwsLcInvitationJoinProtector {
    #[must_use]
    pub const fn new() -> Self {
        Self { handoff_host: None }
    }

    /// Bind a public host key to each fresh invitation before discarding
    /// its signing key. HPKE and the stored v2 descriptor stay unchanged.
    #[must_use]
    pub const fn for_handoff(host: [u8; 32]) -> Self {
        Self {
            handoff_host: Some(host),
        }
    }

    /// Generate a fresh, memory-only (2,2) invitation without a terminal handoff.
    pub fn generate_local_stream_invitation(
        &self,
        issued_at_unix_seconds: u64,
        expires_at_unix_seconds: u64,
    ) -> Result<GeneratedCapabilityInvitationV2, JoinProtectionError> {
        if self.handoff_host.is_some() {
            return Err(JoinProtectionError::Rejected);
        }
        self.generate_for(
            TransportProfile::LocalStream,
            issued_at_unix_seconds,
            expires_at_unix_seconds,
        )
    }

    fn generate_for(
        &self,
        profile: TransportProfile,
        issued_at_unix_seconds: u64,
        expires_at_unix_seconds: u64,
    ) -> Result<GeneratedCapabilityInvitationV2, JoinProtectionError> {
        let crypto = AwsLcCryptoProvider::new();
        let cipher_suite = crypto
            .cipher_suite_provider(CipherSuite::CURVE25519_AES128)
            .ok_or(JoinProtectionError::Rejected)?;
        let mut invitation_id = [0; 16];
        let mut join_challenge = [0; 32];
        let mut invitation_key_id = [0; 16];
        let mut capability = Zeroizing::new([0; 32]);
        let mut signing_seed = Zeroizing::new([0; 32]);
        for output in [
            invitation_id.as_mut_slice(),
            join_challenge.as_mut_slice(),
            invitation_key_id.as_mut_slice(),
            capability.as_mut_slice(),
            signing_seed.as_mut_slice(),
        ] {
            cipher_suite
                .random_bytes(output)
                .map_err(coarse_provider_error)?;
        }

        let generated_hpke = self.generate_invitation_key()?;
        let base = CapabilityInvitationClaims::new(
            invitation_id,
            issued_at_unix_seconds,
            expires_at_unix_seconds,
            join_challenge,
            SecretCapability::new(*capability).map_err(protocol_error)?,
        )
        .map_err(protocol_error)?;
        let claims = CapabilityInvitationV2Claims::new(
            base,
            invitation_key_id,
            *generated_hpke.public_key(),
        )
        .map_err(protocol_error)?;
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let invitation = match profile {
            TransportProfile::LocalMemory => {
                SignedCapabilityInvitationV2::sign(claims, &signing_key)
            }
            TransportProfile::LocalStream => {
                SignedCapabilityInvitationV2::sign_local_stream(claims, &signing_key)
            }
        }
        .map_err(protocol_error)?;

        let host_signature = self.handoff_host.map(|host| {
            signing_key
                .sign(&host_binding(&host, &invitation))
                .to_bytes()
        });
        Ok(GeneratedCapabilityInvitationV2 {
            host_signature,
            invitation,
            private_key: generated_hpke.into_private_key(),
        })
    }
}

impl InvitationJoinProtector for AwsLcInvitationJoinProtector {
    fn generate_capability_invitation(
        &self,
        issued_at_unix_seconds: u64,
        expires_at_unix_seconds: u64,
    ) -> Result<GeneratedCapabilityInvitationV2, JoinProtectionError> {
        self.generate_for(
            TransportProfile::LocalMemory,
            issued_at_unix_seconds,
            expires_at_unix_seconds,
        )
    }

    fn restore_capability_invitation(
        &self,
        canonical_invitation: &[u8],
        private_key: StoredInvitationHpkePrivateKey,
    ) -> Result<GeneratedCapabilityInvitationV2, JoinProtectionError> {
        if canonical_invitation.len() > MAX_SIGNED_INVITATION_BYTES {
            return Err(JoinProtectionError::InputTooLarge);
        }
        let invitation = SignedCapabilityInvitationV2::decode_and_verify(canonical_invitation)
            .map_err(protocol_error)?;
        let reencoded = Zeroizing::new(invitation.encode_canonical().map_err(protocol_error)?);
        if reencoded.as_slice() != canonical_invitation {
            return Err(JoinProtectionError::Rejected);
        }
        let private_key = private_key.0;
        if x25519_public_key(&private_key)? != *invitation.hpke_recipient_public_key() {
            return Err(JoinProtectionError::Rejected);
        }

        Ok(GeneratedCapabilityInvitationV2 {
            host_signature: None,
            invitation,
            private_key,
        })
    }

    fn generate_invitation_key(&self) -> Result<GeneratedInvitationHpkeKey, JoinProtectionError> {
        let hpke = hpke()?;
        let (private_key, public_key) = hpke.generate().map_err(coarse_provider_error)?;
        let private_key = fixed_key(private_key.as_ref())?;
        let public_key = fixed_key(public_key.as_ref())?;
        if public_key.iter().all(|byte| *byte == 0) {
            return Err(JoinProtectionError::Rejected);
        }
        Ok(GeneratedInvitationHpkeKey {
            private_key: InvitationHpkePrivateKey::from_bytes(private_key)?,
            public_key,
        })
    }

    fn seal_capability_request(
        &self,
        invitation: &SignedCapabilityInvitationV2,
        request: &CapabilityJoinRequest,
    ) -> Result<ProtectedJoinRequest, JoinProtectionError> {
        Self::seal_for(TransportProfile::LocalMemory, invitation, request)
    }

    fn open_capability_request(
        &self,
        private_key: &InvitationHpkePrivateKey,
        invitation: &SignedCapabilityInvitationV2,
        protected: &ProtectedJoinRequest,
    ) -> Result<OpenedCapabilityJoinRequest, JoinProtectionError> {
        Self::open_for(
            TransportProfile::LocalMemory,
            private_key,
            invitation,
            protected,
        )
    }
}

impl AwsLcInvitationJoinProtector {
    /// Seal a proposed local-stream request with the signed (2,2) HPKE info.
    pub fn seal_local_stream_request(
        &self,
        invitation: &SignedCapabilityInvitationV2,
        request: &CapabilityJoinRequest,
    ) -> Result<ProtectedJoinRequest, JoinProtectionError> {
        Self::seal_for(TransportProfile::LocalStream, invitation, request)
    }

    /// Open only a proposed (2,2) request, with no alternate-profile retry.
    pub fn open_local_stream_request(
        &self,
        private_key: &InvitationHpkePrivateKey,
        invitation: &SignedCapabilityInvitationV2,
        protected: &ProtectedJoinRequest,
    ) -> Result<OpenedCapabilityJoinRequest, JoinProtectionError> {
        Self::open_for(
            TransportProfile::LocalStream,
            private_key,
            invitation,
            protected,
        )
    }

    fn seal_for(
        profile: TransportProfile,
        invitation: &SignedCapabilityInvitationV2,
        request: &CapabilityJoinRequest,
    ) -> Result<ProtectedJoinRequest, JoinProtectionError> {
        if invitation.transport_profile() != profile {
            return Err(JoinProtectionError::Rejected);
        }
        validate_inner_context(invitation, request)?;
        Self::encrypt(invitation, request)
    }

    fn encrypt(
        invitation: &SignedCapabilityInvitationV2,
        request: &CapabilityJoinRequest,
    ) -> Result<ProtectedJoinRequest, JoinProtectionError> {
        let hpke = hpke()?;
        let recipient_public_key =
            HpkePublicKey::from(invitation.hpke_recipient_public_key().to_vec());
        hpke.public_key_validate(&recipient_public_key)
            .map_err(coarse_provider_error)?;
        let psk_id = psk_id(invitation);
        let info = hpke_info(invitation);
        let psk = HpkePsk::new(&psk_id, invitation.capability().expose_secret());
        let (encapsulated_key, mut sender) = hpke
            .setup_sender(&recipient_public_key, &info, Some(psk))
            .map_err(coarse_provider_error)?;
        let encapsulated_key = fixed_key(&encapsulated_key)?;
        let aad_source = ProtectedJoinRequest::new(
            *invitation.invitation_id(),
            *invitation.invitation_key_id(),
            encapsulated_key,
            vec![0],
        )
        .map_err(protocol_error)?;
        let aad = aad_source.aad_canonical().map_err(protocol_error)?;
        let plaintext = Zeroizing::new(request.encode_canonical().map_err(protocol_error)?);
        let ciphertext = sender
            .seal(Some(&aad), &plaintext)
            .map_err(coarse_provider_error)?;

        ProtectedJoinRequest::new(
            *invitation.invitation_id(),
            *invitation.invitation_key_id(),
            encapsulated_key,
            ciphertext,
        )
        .map_err(protocol_error)
    }

    fn open_for(
        profile: TransportProfile,
        private_key: &InvitationHpkePrivateKey,
        invitation: &SignedCapabilityInvitationV2,
        protected: &ProtectedJoinRequest,
    ) -> Result<OpenedCapabilityJoinRequest, JoinProtectionError> {
        if invitation.transport_profile() != profile
            || protected.invitation_id() != invitation.invitation_id()
            || protected.invitation_key_id() != invitation.invitation_key_id()
        {
            return Err(JoinProtectionError::Rejected);
        }

        let hpke = hpke()?;
        let local_secret = private_key.provider_key();
        let local_public = HpkePublicKey::from(invitation.hpke_recipient_public_key().to_vec());
        hpke.public_key_validate(&local_public)
            .map_err(coarse_provider_error)?;
        let psk_id = psk_id(invitation);
        let info = hpke_info(invitation);
        let psk = HpkePsk::new(&psk_id, invitation.capability().expose_secret());
        let mut receiver = hpke
            .setup_receiver(
                protected.encapsulated_key(),
                &local_secret,
                &local_public,
                &info,
                Some(psk),
            )
            .map_err(coarse_provider_error)?;
        let aad = protected.aad_canonical().map_err(protocol_error)?;
        // The opened plaintext is a complete CapabilityJoinRequest, which carries
        // the one-use deposit capability. It takes zeroizing ownership on both
        // the success and the rejection path.
        let plaintext = Zeroizing::new(
            receiver
                .open(Some(&aad), protected.ciphertext())
                .map_err(coarse_provider_error)?,
        );
        let request = match profile {
            TransportProfile::LocalMemory => CapabilityJoinRequest::decode_canonical(&plaintext),
            TransportProfile::LocalStream => CapabilityJoinRequest::decode_local_stream(&plaintext),
        }
        .map_err(|_| JoinProtectionError::Rejected)?;
        validate_inner_context(invitation, &request)?;
        Ok(OpenedCapabilityJoinRequest {
            request,
            invitation_signature: *invitation.signature(),
        })
    }
}

fn x25519_public_key(
    private_key: &InvitationHpkePrivateKey,
) -> Result<[u8; HPKE_KEY_BYTES], JoinProtectionError> {
    let private_key = agreement::PrivateKey::from_private_key(&agreement::X25519, &private_key.0)
        .map_err(coarse_provider_error)?;
    let public_key = private_key
        .compute_public_key()
        .map_err(coarse_provider_error)?;
    fixed_key(public_key.as_ref())
}

fn hpke() -> Result<AwsLcHpke, JoinProtectionError> {
    let suite = CipherSuite::CURVE25519_AES128;
    let kem = dhkem(suite).ok_or(JoinProtectionError::Rejected)?;
    let kdf = AwsLcHkdf::new(suite).ok_or(JoinProtectionError::Rejected)?;
    let aead = AwsLcAead::new(suite).ok_or(JoinProtectionError::Rejected)?;
    Ok(Hpke::new(kem, kdf, Some(aead)))
}

fn validate_inner_context(
    invitation: &SignedCapabilityInvitationV2,
    request: &CapabilityJoinRequest,
) -> Result<(), JoinProtectionError> {
    if request.transport_profile() != invitation.transport_profile()
        || request.invitation_id() != invitation.invitation_id()
        || request.join_challenge() != invitation.join_challenge()
        || request.invitation_key_id() != invitation.invitation_key_id()
        || request.intended_verifier() != invitation.inviter_verifying_key()
        || request.issued_at_unix_seconds() < invitation.issued_at_unix_seconds()
        || request.expires_at_unix_seconds() > invitation.expires_at_unix_seconds()
    {
        return Err(JoinProtectionError::Rejected);
    }
    Ok(())
}

fn psk_id(invitation: &SignedCapabilityInvitationV2) -> Vec<u8> {
    let mut psk_id = Vec::with_capacity(PSK_ID_DOMAIN.len() + 64);
    psk_id.extend_from_slice(PSK_ID_DOMAIN);
    psk_id.extend_from_slice(invitation.invitation_id());
    psk_id.extend_from_slice(invitation.join_challenge());
    psk_id.extend_from_slice(invitation.invitation_key_id());
    psk_id
}

fn hpke_info(invitation: &SignedCapabilityInvitationV2) -> Vec<u8> {
    let mut info = Vec::with_capacity(INFO_DOMAIN.len() + 138);
    info.extend_from_slice(INFO_DOMAIN);
    for value in [
        invitation.schema_version(),
        invitation.invitation_encryption_suite() as u16,
        invitation.join_request_schema() as u16,
        invitation.application_protocol_version() as u16,
        invitation.transport_profile() as u16,
    ] {
        info.extend_from_slice(&value.to_be_bytes());
    }
    info.extend_from_slice(invitation.invitation_id());
    info.extend_from_slice(invitation.join_challenge());
    info.extend_from_slice(invitation.invitation_key_id());
    info.extend_from_slice(invitation.hpke_recipient_public_key());
    info.extend_from_slice(invitation.inviter_verifying_key());
    info
}

fn fixed_key(bytes: &[u8]) -> Result<[u8; HPKE_KEY_BYTES], JoinProtectionError> {
    bytes.try_into().map_err(|_| JoinProtectionError::Rejected)
}

fn protocol_error(error: session_protocol::WireError) -> JoinProtectionError {
    match error {
        session_protocol::WireError::WireObjectTooLarge { .. }
        | session_protocol::WireError::KeyPackageTooLarge { .. }
        | session_protocol::WireError::ProtectedJoinCiphertextTooLarge { .. } => {
            JoinProtectionError::InputTooLarge
        }
        _ => JoinProtectionError::Rejected,
    }
}

fn coarse_provider_error<T>(_: T) -> JoinProtectionError {
    JoinProtectionError::Rejected
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use hpke::{
        Deserializable, Kem as KemTrait, OpModeR, PskBundle, aead::AesGcm128, kdf::HkdfSha256,
        kem::X25519HkdfSha256, setup_receiver,
    };
    use mls_rs_core::crypto::{HpkeCiphertext, HpkePsk};
    use session_protocol::{
        CapabilityInvitationClaims, CapabilityInvitationV2Claims, CapabilityJoinRequest,
        DepositCapability, InvitationJoinBinding, JoinRequestBinding, LocalWelcomeDepositEndpoint,
        MlsKeyPackageBinding, SecretCapability, SignedCapabilityInvitationV2,
    };

    use super::*;

    const INVITATION_ID: [u8; 16] = [0x11; 16];
    const JOIN_CHALLENGE: [u8; 32] = [0x22; 32];
    const CAPABILITY: [u8; 32] = [0x33; 32];
    const INVITATION_KEY_ID: [u8; 16] = [0x44; 16];
    const ISSUED_AT: u64 = 1_700_000_000;
    const EXPIRES_AT: u64 = ISSUED_AT + 3_600;

    fn invitation(recipient_public_key: [u8; 32]) -> SignedCapabilityInvitationV2 {
        let base = CapabilityInvitationClaims::new(
            INVITATION_ID,
            ISSUED_AT,
            EXPIRES_AT,
            JOIN_CHALLENGE,
            SecretCapability::new(CAPABILITY).expect("fixture capability is nonzero"),
        )
        .expect("fixture invitation claims are valid");
        let claims =
            CapabilityInvitationV2Claims::new(base, INVITATION_KEY_ID, recipient_public_key)
                .expect("fixture v2 claims are valid");
        SignedCapabilityInvitationV2::sign(claims, &SigningKey::from_bytes(&[0xa5; 32]))
            .expect("fixture signing succeeds")
    }

    #[test]
    fn invitation_host_v1_requires_the_exact_host_and_descriptor() {
        let signed = invitation([0x55; 32]);
        let host = [0x66; 32];
        let input = [
            b"session-chat/invitation-host/v1\0".as_slice(),
            &host,
            signed.signature(),
        ]
        .concat();
        let signature = SigningKey::from_bytes(&[0xa5; 32]).sign(&input).to_bytes();
        verify_invitation_host(&signed, &host, &signature).unwrap();
        assert!(verify_invitation_host(&signed, &[0x67; 32], &signature).is_err());
        // Same issuer and host but a different invitation.
        assert!(verify_invitation_host(&invitation([0x56; 32]), &host, &signature).is_err());
    }

    fn request() -> CapabilityJoinRequest {
        let signing_key = SigningKey::from_bytes(&[0xa5; 32]);
        let invitation = InvitationJoinBinding::new(
            INVITATION_ID,
            JOIN_CHALLENGE,
            INVITATION_KEY_ID,
            signing_key.verifying_key().to_bytes(),
        )
        .expect("fixture invitation binding is valid");
        let request = JoinRequestBinding::new([0x55; 16], ISSUED_AT + 1, EXPIRES_AT, [0x66; 32])
            .expect("fixture request binding is valid");
        let mls = MlsKeyPackageBinding::new(
            [0x77; 32],
            b"key-package".to_vec(),
            [0x88; 32],
            SigningKey::from_bytes(&[0xb6; 32])
                .verifying_key()
                .to_bytes(),
        )
        .expect("fixture MLS binding is valid");
        let endpoint = LocalWelcomeDepositEndpoint::new(
            [0x99; 16],
            [0xaa; 16],
            DepositCapability::new([0xbb; 32]).expect("fixture deposit capability is nonzero"),
            EXPIRES_AT,
        )
        .expect("fixture endpoint is valid");

        CapabilityJoinRequest::new(invitation, request, mls, endpoint)
            .expect("fixture inner request is valid")
    }

    #[test]
    fn local_stream_info_is_required_to_authenticate_the_ciphertext() {
        let protector = AwsLcInvitationJoinProtector::new();
        let generated = protector
            .generate_local_stream_invitation(ISSUED_AT, ISSUED_AT + 600)
            .unwrap();
        let signed = generated.invitation();
        let end = ISSUED_AT + 119;
        let make_request = |issue, challenge| {
            CapabilityJoinRequest::new_local_stream(
                InvitationJoinBinding::new(
                    *signed.invitation_id(),
                    challenge,
                    *signed.invitation_key_id(),
                    *signed.inviter_verifying_key(),
                )
                .unwrap(),
                JoinRequestBinding::new([1; 16], issue, end, [2; 32]).unwrap(),
                MlsKeyPackageBinding::new(
                    [3; 32],
                    vec![4],
                    [5; 32],
                    *signed.inviter_verifying_key(),
                )
                .unwrap(),
                LocalWelcomeDepositEndpoint::new_local_stream(
                    [6; 16],
                    [7; 16],
                    DepositCapability::new([8; 32]).unwrap(),
                    end,
                )
                .unwrap(),
            )
            .unwrap()
        };
        let request = make_request(ISSUED_AT, *signed.join_challenge());
        assert!(protector.seal_capability_request(signed, &request).is_err());
        let protected = protector
            .seal_local_stream_request(signed, &request)
            .unwrap();
        let key = generated.private_key();
        assert!(
            protector
                .open_capability_request(key, signed, &protected)
                .is_err()
        );
        let opened = protector
            .open_local_stream_request(key, signed, &protected)
            .unwrap();
        assert!(opened.request() == &request);

        // Model a holder who bypasses the sender checks but authenticates with
        // the correct HPKE context. Neither request can reach admission.
        let mut changed = *signed.join_challenge();
        changed[0] ^= 1;
        for invalid in [
            make_request(ISSUED_AT - 1, *signed.join_challenge()),
            make_request(ISSUED_AT, changed),
        ] {
            assert!(
                protector
                    .seal_local_stream_request(signed, &invalid)
                    .is_err()
            );
            let sealed = AwsLcInvitationJoinProtector::encrypt(signed, &invalid).unwrap();
            assert!(
                protector
                    .open_local_stream_request(key, signed, &sealed)
                    .is_err()
            );
        }

        let mut info = hpke_info(signed);
        let start = INFO_DOMAIN.len();
        assert_eq!(&info[start..start + 10], &[0, 2, 0, 1, 0, 1, 0, 2, 0, 2]);
        let ciphertext = HpkeCiphertext {
            kem_output: protected.encapsulated_key().to_vec(),
            ciphertext: protected.ciphertext().to_vec(),
        };
        let id = psk_id(signed);
        for (application, transport) in [(2, 2), (1, 2), (2, 1), (1, 1)] {
            info[start + 7] = application;
            info[start + 9] = transport;
            let result = hpke().unwrap().open(
                &ciphertext,
                &key.provider_key(),
                &HpkePublicKey::from(signed.hpke_recipient_public_key().to_vec()),
                &info,
                Some(HpkePsk::new(&id, signed.capability().expose_secret())),
                Some(&protected.aad_canonical().unwrap()),
            );
            assert_eq!(result.is_ok(), (application, transport) == (2, 2));
        }
    }

    #[test]
    fn aws_lc_output_opens_with_independent_hpke_implementation() {
        type IndependentKem = X25519HkdfSha256;

        let protector = AwsLcInvitationJoinProtector::new();
        let generated = protector
            .generate_invitation_key()
            .expect("provider key generation succeeds");
        let signed = invitation(*generated.public_key());
        let private_key = generated.into_private_key();
        let request = request();
        let protected = protector
            .seal_capability_request(&signed, &request)
            .expect("bounded request seals");

        let receiver_private = <IndependentKem as KemTrait>::PrivateKey::from_bytes(&private_key.0)
            .expect("AWS-LC private key uses the standard X25519 encoding");
        let encapsulated =
            <IndependentKem as KemTrait>::EncappedKey::from_bytes(protected.encapsulated_key())
                .expect("AWS-LC encapsulated key uses the standard X25519 encoding");
        let psk_id = psk_id(&signed);
        let bundle = PskBundle::new(signed.capability().expose_secret(), &psk_id)
            .expect("the profile has a nonempty PSK and identifier");
        let mut receiver = setup_receiver::<AesGcm128, HkdfSha256, IndependentKem>(
            &OpModeR::Psk(bundle),
            &receiver_private,
            &encapsulated,
            &hpke_info(&signed),
        )
        .expect("independent provider accepts the standard context");
        let plaintext = receiver
            .open(
                protected.ciphertext(),
                &protected.aad_canonical().expect("AAD encodes"),
            )
            .expect("independent provider authenticates the AWS-LC output");

        assert_eq!(
            plaintext,
            request.encode_canonical().expect("request encodes")
        );
    }

    #[test]
    fn aws_lc_opens_rfc_9180_psk_vector() {
        let receiver_public =
            decode_hex("9fed7e8c17387560e92cc6462a68049657246a09bfa8ade7aefe589672016366");
        let receiver_private =
            decode_hex("c5eb01eb457fe6c6f57577c5413b931550a162c71a03ac8d196babbd4e5ce0fd");
        let encapsulated =
            decode_hex("0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b");
        let ciphertext = decode_hex(
            "e52c6fed7f758d0cf7145689f21bc1be6ec9ea097fef4e959440012f4feb73fb611b946199e681f4cfc34db8ea",
        );
        let psk = decode_hex("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82");
        let psk_id = decode_hex("456e6e796e20447572696e206172616e204d6f726961");
        let info = decode_hex("4f6465206f6e2061204772656369616e2055726e");
        let aad = decode_hex("436f756e742d30");
        let expected = decode_hex("4265617574792069732074727574682c20747275746820626561757479");
        let hpke = hpke().expect("fixed provider suite exists");

        let plaintext = hpke
            .open(
                &HpkeCiphertext {
                    kem_output: encapsulated,
                    ciphertext,
                },
                &HpkeSecretKey::from(receiver_private),
                &HpkePublicKey::from(receiver_public),
                &info,
                Some(HpkePsk::new(&psk_id, &psk)),
                Some(&aad),
            )
            .expect("AWS-LC opens the RFC 9180 PSK vector");

        assert_eq!(plaintext.as_slice(), expected);
    }

    #[test]
    fn typed_psk_identifier_and_info_match_the_adopted_byte_contract() {
        let recipient_public_key = [0xd1; 32];
        let signed = invitation(recipient_public_key);
        let mut expected_psk_id = b"session-chat/invitation-capability-psk/v1\0".to_vec();
        expected_psk_id.extend_from_slice(&INVITATION_ID);
        expected_psk_id.extend_from_slice(&JOIN_CHALLENGE);
        expected_psk_id.extend_from_slice(&INVITATION_KEY_ID);

        let mut expected_info = b"session-chat/join-request-hpke/v1\0".to_vec();
        for selection in [2_u16, 1, 1, 1, 1] {
            expected_info.extend_from_slice(&selection.to_be_bytes());
        }
        expected_info.extend_from_slice(&INVITATION_ID);
        expected_info.extend_from_slice(&JOIN_CHALLENGE);
        expected_info.extend_from_slice(&INVITATION_KEY_ID);
        expected_info.extend_from_slice(&recipient_public_key);
        expected_info.extend_from_slice(signed.inviter_verifying_key());

        assert_eq!(psk_id(&signed), expected_psk_id);
        assert_eq!(hpke_info(&signed), expected_info);
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0, "hex fixture must have full bytes");
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let pair = std::str::from_utf8(pair).expect("hex fixture is ASCII");
                u8::from_str_radix(pair, 16).expect("hex fixture is valid")
            })
            .collect()
    }
}
