//! This run's one MLS identity: one KeyPackage, one import, one epoch.

use crate::{
    Refused, Result,
    body::{self, Body},
    clock::Clock,
    invitation::Limits,
    mls_wire::{self, Leaf},
};
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, ExtensionList, Group, MlsMessage,
    client_builder::MlsConfig,
    extension::ExtensionType,
    group::ReceivedMessage,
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
const LEAF_LIFE: Duration = Duration::from_secs(3_600);

pub struct KeyPackage {
    pub message: Vec<u8>,
    pub reference: [u8; 32],
    pub leaf: Leaf,
}

pub struct Candidate<C: MlsConfig> {
    client: Client<C>,
    pub package: KeyPackage,
}

fn provider() -> AwsLcCryptoProvider {
    AwsLcCryptoProvider::with_enabled_cipher_suites(vec![SUITE])
}

fn suite() -> Result<impl CipherSuiteProvider> {
    provider().cipher_suite_provider(SUITE).ok_or(Refused)
}

/// Fresh nonzero bytes from the provider's generator.
pub fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    suite()?
        .random_bytes(bytes.as_mut_slice())
        .map_err(|_| Refused)?;
    (*bytes != [0; N]).then_some(bytes).ok_or(Refused)
}

/// A client with a fresh Basic identity and only the closed capabilities.
pub fn new_client() -> Result<Client<impl MlsConfig>> {
    let (secret, public) = suite()?.signature_key_generate().map_err(|_| Refused)?;
    let credential = BasicCredential::new(random::<32>()?.to_vec());
    Ok(Client::builder()
        .crypto_provider(provider())
        .identity_provider(BasicIdentityProvider::new())
        .key_package_lifetime(LEAF_LIFE)
        .signing_identity(
            SigningIdentity::new(credential.into_credential(), public),
            secret,
            SUITE,
        )
        .build())
}

pub fn new_candidate(limits: Limits) -> Result<Candidate<impl MlsConfig>> {
    Candidate::new(new_client()?, limits)
}

impl<C: MlsConfig> Candidate<C> {
    pub fn new(client: Client<C>, limits: Limits) -> Result<Self> {
        let made = client
            .generate_key_package_message(
                ExtensionList::new(),
                ExtensionList::new(),
                Some(MlsTime::from(limits.leaf_from)),
            )
            .map_err(|_| Refused)?;
        let message = made.to_bytes().map_err(|_| Refused)?;
        let leaf = mls_wire::key_package(&message)?;
        check_life(&leaf, limits)?;

        let suite = suite()?;
        let hashed = suite
            .hash(&mls_wire::reference_input(&message)?)
            .map_err(|_| Refused)?;
        let library = made
            .key_package_reference(&suite)
            .map_err(|_| Refused)?
            .ok_or(Refused)?;
        if hashed != *library {
            return Err(Refused);
        }
        let reference = hashed.try_into().map_err(|_| Refused)?;
        Ok(Self {
            client,
            package: KeyPackage {
                message,
                reference,
                leaf,
            },
        })
    }

    /// Checks and imports the one Welcome. Any failure drops the identity.
    pub fn join(
        self,
        envelope: &[u8],
        clock: &mut Clock,
        request_end: u64,
        limits: Limits,
    ) -> Result<Session<C>> {
        let payload = body::unwrap(envelope, request_end)?;
        if mls_wire::welcome_recipient(payload)? != self.package.reference {
            return Err(Refused);
        }
        let welcome = exact_message(payload)?;
        let now = clock.before(request_end)?.now;
        let (group, info) = self
            .client
            .join_group(None, &welcome, Some(MlsTime::from(now)))
            .map_err(|_| Refused)?;
        clock.before(request_end)?;

        let mut extensions = info.group_info_extensions.iter();
        let only_tree = extensions.next().map(|e| e.extension_type)
            == Some(ExtensionType::RATCHET_TREE)
            && extensions.next().is_none();
        if !only_tree || info.sender != 0 || group.current_member_index() != 1 {
            return Err(Refused);
        }
        let header = check_group(&group, &self.package.leaf, limits)?;
        Ok(Session {
            group,
            header,
            end: limits.session_end,
            sent: 0,
            received: 0,
        })
    }
}

fn check_life(leaf: &Leaf, limits: Limits) -> Result<()> {
    let exact = leaf.not_before == limits.leaf_from && leaf.not_after == limits.leaf_to;
    exact.then_some(()).ok_or(Refused)
}

/// Returns the 47 bytes that start every message of this group.
fn check_group<C: MlsConfig>(group: &Group<C>, own: &Leaf, limits: Limits) -> Result<[u8; 47]> {
    let context = group.context();
    let id: [u8; 32] = context
        .group_id
        .as_slice()
        .try_into()
        .map_err(|_| Refused)?;
    if context.protocol_version != mls_rs::ProtocolVersion::MLS_10
        || context.cipher_suite != SUITE
        || context.epoch != 1
        || id == [0; 32]
        || context.extensions.iter().next().is_some()
    {
        return Err(Refused);
    }
    let tree = group.export_tree().to_bytes().map_err(|_| Refused)?;
    let [host, guest] = mls_wire::two_leaves(&tree)?;
    check_life(&host, limits)?;
    check_life(&guest, limits)?;
    if guest != *own || host.identity == guest.identity || host.signature_key == guest.signature_key
    {
        return Err(Refused);
    }

    let mut header = [0; 47];
    header[..5].copy_from_slice(&[0, 1, 0, 2, 32]);
    header[5..37].copy_from_slice(&id);
    header[44] = 1; // epoch
    header[45] = 1; // application message, then no authenticated data
    Ok(header)
}

/// Decodes one MLS message and refuses anything the library would rewrite.
fn exact_message(bytes: &[u8]) -> Result<MlsMessage> {
    let message = MlsMessage::from_bytes(bytes).map_err(|_| Refused)?;
    let same = message.to_bytes().is_ok_and(|encoded| encoded == bytes);
    same.then_some(message).ok_or(Refused)
}

pub struct Session<C: MlsConfig> {
    group: Group<C>,
    header: [u8; 47],
    pub end: u64,
    sent: u64,
    received: u64,
}

impl<C: MlsConfig> Session<C> {
    pub fn seal(&mut self, body: &Body) -> Result<Vec<u8>> {
        let plain = body.encode(self.sent)?;
        self.sent += 1;
        let message = self
            .group
            .encrypt_application_message(&plain, Vec::new())
            .and_then(|message| message.to_bytes())
            .map_err(|_| Refused)?;
        if !message.starts_with(&self.header) {
            return Err(Refused);
        }
        body::wrap(&*random::<16>()?, self.end, &message)
    }

    /// Opens the peer's next message. `ready` belongs to the guest alone.
    pub fn open(&mut self, envelope: &[u8], clock: &mut Clock) -> Result<Body> {
        let payload = body::unwrap(envelope, self.end)?;
        if !payload.starts_with(&self.header) {
            return Err(Refused);
        }
        let message = exact_message(payload)?;
        let now = clock.before(self.end)?.now;
        let received = self
            .group
            .process_incoming_message_with_time(message, MlsTime::from(now))
            .map_err(|_| Refused)?;
        let ReceivedMessage::ApplicationMessage(message) = received else {
            return Err(Refused);
        };
        if message.sender_index != 0 || !message.authenticated_data.is_empty() {
            return Err(Refused);
        }
        let body = Body::decode(message.data(), self.received)?;
        self.received += 1;
        (body != Body::Ready).then_some(body).ok_or(Refused)
    }
}
