//! The exact KeyPackage, the one Add and the two-member group.

use crate::{
    Refused, Result,
    admission::{Issued, Request},
    clock::Now,
    quiet, require, tls,
    wire::Inner,
};
use ed25519_dalek::VerifyingKey;
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, ExtensionList, Group, MlsMessage,
    ProtocolVersion,
    client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider},
    external_client::ExternalClient,
    group::{CommitEffect, ReceivedMessage, proposal::Proposal},
    identity::{
        SigningIdentity,
        basic::{BasicCredential, BasicIdentityProvider},
    },
    time::MlsTime,
};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use std::time::Duration;
use zeroize::Zeroizing;

const SUITE: CipherSuite = CipherSuite::CURVE25519_AES128;
const LEAF_SECONDS: u64 = 3600;
const LEAF_BACKDATE: u64 = 5;

type Config = WithIdentityProvider<
    BasicIdentityProvider,
    WithCryptoProvider<AwsLcCryptoProvider, BaseConfig>,
>;

fn provider() -> AwsLcCryptoProvider {
    AwsLcCryptoProvider::with_enabled_cipher_suites(vec![SUITE])
}

pub(crate) fn suite() -> Result<impl CipherSuiteProvider> {
    provider().cipher_suite_provider(SUITE).ok_or(Refused)
}

/// Fresh random bytes. All zeros is reserved, so it refuses.
pub(crate) fn nonzero<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    quiet(suite()?.random_bytes(&mut bytes))?;
    require(bytes != [0; N])?;
    Ok(bytes)
}

/// The exact package that passed every check. The one Add consumes it.
pub(crate) struct Package {
    message: MlsMessage,
    leaf: Vec<u8>,
    identity: [u8; 32],
    key: [u8; 32],
    pub(crate) reference: [u8; 32],
}

impl Package {
    pub(crate) fn verify(claim: &Inner, start: u64, now: Now) -> Result<Self> {
        let bytes = &claim.key_package;
        let leaf = tls::key_package(bytes, start)?;
        let message = quiet(MlsMessage::from_bytes(bytes))?;
        require(quiet(message.to_bytes())? == *bytes)?;

        // Signatures, key forms and lifetime, by the library.
        let external = ExternalClient::builder()
            .crypto_provider(provider())
            .identity_provider(BasicIdentityProvider::new())
            .build();
        let time = MlsTime::from(now.guarded);
        let package = quiet(external.validate_key_package(message.clone(), Some(time)))?;
        let reference = quiet(package.to_reference(&suite()?))?;

        require(reference[..] == claim.reference)?;
        require(leaf.identity == claim.identity && leaf.key == claim.leaf_key)?;
        require(!quiet(VerifyingKey::from_bytes(&leaf.key))?.is_weak())?;
        Ok(Self {
            message,
            leaf: leaf.raw.to_vec(),
            identity: leaf.identity,
            key: leaf.key,
            reference: claim.reference,
        })
    }
}

/// An applied Add that nobody outside has seen. Dropping it leaves no member.
pub struct Candidate {
    member: Member,
    welcome: Vec<u8>,
}

impl Candidate {
    /// Creates the group, adds the approved package once and checks the result.
    pub fn stage(request: Request, now: Now) -> Result<Self> {
        let Request { package, start, .. } = request;
        let suite = suite()?;
        let id: [u8; 32] = nonzero()?;
        let identity: [u8; 32] = nonzero()?;
        let (secret, public) = quiet(suite.signature_key_generate())?;
        let key: [u8; 32] = quiet(public.as_bytes().try_into())?;
        require(identity != package.identity && key != package.key)?;

        let credential = BasicCredential::new(identity.to_vec()).into_credential();
        let client: Client<Config> = Client::builder()
            .key_package_lifetime(Duration::from_secs(LEAF_SECONDS))
            .crypto_provider(provider())
            .identity_provider(BasicIdentityProvider::new())
            .signing_identity(SigningIdentity::new(credential, public), secret, SUITE)
            .build();
        let not_before = start.checked_sub(LEAF_BACKDATE).ok_or(Refused)?;
        let mut group = quiet(client.create_group_with_id(
            id.to_vec(),
            ExtensionList::new(),
            ExtensionList::new(),
            Some(MlsTime::from(not_before)),
        ))?;

        let output = quiet(
            quiet(group.commit_builder().add_member(package.message))?
                .commit_time(MlsTime::from(now.guarded))
                .build(),
        )?;
        require(!output.contains_update_path && output.ratchet_tree.is_none())?;
        require(output.external_commit_group_info.is_none())?;
        let [welcome] = output.welcome_messages.as_slice() else {
            return Err(Refused);
        };
        let welcome = quiet(welcome.to_bytes())?;
        require(tls::only_recipient(&welcome)? == package.reference)?;

        let applied = quiet(group.apply_pending_commit())?;
        let CommitEffect::NewEpoch(epoch) = applied.effect else {
            return Err(Refused);
        };
        let one_add = matches!(epoch.applied_proposals.as_slice(),
            [only] if matches!(only.proposal, Proposal::Add(_)));
        require(one_add && !applied.is_external && applied.committer == 0)?;

        let context = group.context();
        require(context.protocol_version == ProtocolVersion::MLS_10)?;
        require(context.cipher_suite == SUITE && context.epoch == 1)?;
        require(context.group_id == id && context.extensions.is_empty())?;
        require(group.current_member_index() == 0)?;
        let tree = quiet(group.export_tree().to_bytes())?;
        let [host, guest] = tls::two_leaves(&tree, start)?;
        require(host.identity == identity && host.key == key)?;
        require(guest.raw == package.leaf)?;

        Ok(Self {
            member: Member { group, id },
            welcome,
        })
    }

    /// Lets the caller finish everything that can fail before the commit.
    pub fn welcome(&self) -> &[u8] {
        &self.welcome
    }

    /// The in-memory commit. It keeps the group and ends the invitation as one
    /// step that cannot fail.
    pub fn commit(self, invitation: Issued) -> Member {
        drop(invitation);
        self.member
    }
}

/// The host's side of the committed group.
pub struct Member {
    group: Group<Config>,
    id: [u8; 32],
}

impl Member {
    pub fn group_id(&self) -> &[u8] {
        &self.id
    }

    /// The 47 bytes that start every message of this session.
    fn header(&self) -> Vec<u8> {
        [
            &[0, 1, 0, 2, 0x20][..],
            &self.id,
            &1u64.to_be_bytes(),
            &[1, 0],
        ]
        .concat()
    }

    pub(crate) fn protect(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        let message = quiet(self.group.encrypt_application_message(body, Vec::new()))?;
        let bytes = quiet(message.to_bytes())?;
        require(bytes.starts_with(&self.header()))?;
        Ok(bytes)
    }

    pub(crate) fn unprotect(&mut self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        require(bytes.starts_with(&self.header()))?;
        let message = quiet(MlsMessage::from_bytes(bytes))?;
        require(quiet(message.to_bytes())? == bytes)?;
        match quiet(self.group.process_incoming_message(message))? {
            ReceivedMessage::ApplicationMessage(message) => {
                require(message.sender_index == 1 && message.authenticated_data.is_empty())?;
                Ok(Zeroizing::new(message.data().to_vec()))
            }
            _ => Err(Refused),
        }
    }
}
