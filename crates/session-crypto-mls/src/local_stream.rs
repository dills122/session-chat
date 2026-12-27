//! Opt-in MLS boundary for the proposed (2,2) in-memory experiment (ADR 0040).
//! The caller owns policy, invitation and request deadlines, admission, framing,
//! and the message body and sequence rules. Neither role authenticates a person.

use super::*;

const HOST: u32 = 0;
const GUEST: u32 = 1;
const MAX_WIRE_BYTES: usize = 4_096;
const MAX_BODY_BYTES: usize = 1_036;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct LeafLifetime {
    start: u64,
    end: u64,
}

impl LeafLifetime {
    fn for_invitation(issued_at: u64) -> Result<Self, MlsAdapterError> {
        Ok(Self {
            start: issued_at
                .checked_sub(5)
                .ok_or(MlsAdapterError::RejectedKeyPackage)?,
            end: issued_at
                .checked_add(3_595)
                .ok_or(MlsAdapterError::RejectedKeyPackage)?,
        })
    }

    pub(super) fn matches(self, leaf: &LeafNode) -> bool {
        matches!(&leaf.leaf_node_source, LeafNodeSource::KeyPackage(times)
            if times.not_before.seconds_since_epoch() == self.start
                && times.not_after.seconds_since_epoch() == self.end)
    }
}

impl<C: ExternalMlsConfig> KeyPackageValidator<C> {
    /// Checks the exact MLS message and invitation-relative lifetime before
    /// reservation. Admission must still compare all three binding fields.
    pub fn validate_local_stream_key_package(
        &self,
        encoded: &[u8],
        issued_at: u64,
        now: u64,
    ) -> Result<ValidatedKeyPackage, MlsAdapterError> {
        if !encoded.starts_with(&[0, 1, 0, 5]) {
            return Err(MlsAdapterError::RejectedKeyPackage);
        }
        self.validate_package(encoded, now, Some(LeafLifetime::for_invitation(issued_at)?))
    }
}

/// One fresh local-stream group awaiting the approved guest's exact package.
pub struct LocalStreamHost<C: MlsConfig> {
    client: SessionMlsClient<C, TransientStorage>,
    group: SessionMlsGroup<C, TransientStorage>,
    lifetime: LeafLifetime,
}

/// Creates the host's in-memory group after approval, using the signed
/// invitation issue time for the host leaf and a fresh random group ID.
pub fn create_local_stream_host(
    issued_at: u64,
) -> Result<LocalStreamHost<impl MlsConfig>, MlsAdapterError> {
    let lifetime = LeafLifetime::for_invitation(issued_at)?;
    let client = create_client()?;
    let mut id = [0; SESSION_GROUP_ID_BYTES];
    phase_one_crypto_provider()
        .cipher_suite_provider(CIPHERSUITE)
        .ok_or(MlsAdapterError::UnexpectedProviderOutput)?
        .random_bytes(&mut id)
        .map_err(|_| MlsAdapterError::ProtocolRejected)?;
    let group = client.create_group(SessionGroupId::new(id)?, lifetime.start)?;
    Ok(LocalStreamHost {
        client,
        group,
        lifetime,
    })
}

impl<C: MlsConfig> LocalStreamHost<C> {
    /// Stages one checked candidate for the admission owner. Keep both
    /// outputs private until final policy/time checks and invitation consumption
    /// succeed. Discard both on refusal. This operation cannot be retried.
    pub fn stage_add(
        mut self,
        validated: ValidatedKeyPackage,
        now: u64,
    ) -> Result<(LocalStreamGroup<C>, WelcomeMessage), MlsAdapterError> {
        let added = self
            .group
            .prepare_add_for(validated, now, Some(self.lifetime))?
            .apply()?;
        check_recipient(added.welcome(), added.key_package_reference())?;
        self.client.validate_local_identity(&self.group)?;
        let group = LocalStreamGroup::checked(
            self.group,
            self.lifetime,
            HOST,
            &added.0.credential_identity,
            &added.0.leaf_signature_key,
        )?;
        Ok((group, added.into_welcome()))
    }
}

/// Owns one in-memory guest identity and its only KeyPackage.
pub struct LocalStreamGuest<C: MlsConfig> {
    client: SessionMlsClient<C, TransientStorage>,
    package: KeyPackageMessage,
    validated: ValidatedKeyPackage,
    lifetime: LeafLifetime,
}

/// Generates a guest package at invitation issue time minus five seconds.
/// The separate current time is used for provider validation.
pub fn create_local_stream_guest(
    issued_at: u64,
    now: u64,
) -> Result<LocalStreamGuest<impl MlsConfig>, MlsAdapterError> {
    let lifetime = LeafLifetime::for_invitation(issued_at)?;
    let client = create_client()?;
    let package = client.generate_key_package(lifetime.start)?;
    let validated = create_key_package_validator().validate_local_stream_key_package(
        package.as_bytes(),
        issued_at,
        now,
    )?;
    if validated.credential_identity != client.credential_identity.0
        || validated.leaf_signature_key != client.signature_public_key
    {
        return Err(MlsAdapterError::UnexpectedProviderOutput);
    }
    Ok(LocalStreamGuest {
        client,
        package,
        validated,
        lifetime,
    })
}

fn check_recipient(
    welcome: &WelcomeMessage,
    reference: &KeyPackageReference,
) -> Result<MlsMessage, MlsAdapterError> {
    if !welcome.as_bytes().starts_with(&[0, 1, 0, 3]) {
        return Err(MlsAdapterError::ProtocolRejected);
    }
    let message =
        decode_exact(welcome.as_bytes()).map_err(|_| MlsAdapterError::ProtocolRejected)?;
    if message.cipher_suite() != Some(CIPHERSUITE)
        || !matches!(message.welcome_key_package_references().as_slice(),
            [recipient] if recipient.as_ref() == reference)
    {
        return Err(MlsAdapterError::ProtocolRejected);
    }
    Ok(message)
}

impl<C: MlsConfig> LocalStreamGuest<C> {
    /// MLS message bytes for the protected request.
    #[must_use]
    pub fn key_package(&self) -> &KeyPackageMessage {
        &self.package
    }

    /// Borrow the binding fields for the request and independent comparison.
    #[must_use]
    pub fn validated(&self) -> &ValidatedKeyPackage {
        &self.validated
    }

    /// Spends the only Welcome attempt and checks the sole recipient before
    /// import, leaving the caller a chance to recheck the request deadline.
    pub fn check_welcome(
        self,
        welcome: WelcomeMessage,
    ) -> Result<LocalStreamWelcome<C>, MlsAdapterError> {
        self.client.transition_transient_use(
            TRANSIENT_CLIENT_KEY_PACKAGE_ISSUED,
            TRANSIENT_CLIENT_CONSUMED,
        )?;
        let message = check_recipient(&welcome, self.validated.key_package_reference())?;
        Ok(LocalStreamWelcome {
            guest: self,
            message,
        })
    }
}

/// A recipient-checked Welcome bound to this run's guest, awaiting import.
pub struct LocalStreamWelcome<C: MlsConfig> {
    guest: LocalStreamGuest<C>,
    message: MlsMessage,
}

impl<C: MlsConfig> LocalStreamWelcome<C> {
    /// Imports once, after the caller checks the request deadline. The pinned
    /// provider verifies GroupInfo and exposes its signer as `sender`. It does
    /// not expose the encrypted GroupSecrets or the host's unsent Commit.
    pub fn join(self, now: u64) -> Result<LocalStreamGroup<C>, MlsAdapterError> {
        let (group, info) = self.guest.client.import_welcome(&self.message, now)?;
        if info.sender != HOST || info.group_info_extensions().len() != 1 {
            return Err(MlsAdapterError::ProtocolRejected);
        }
        LocalStreamGroup::checked(
            group,
            self.guest.lifetime,
            GUEST,
            self.guest.validated.credential_identity(),
            self.guest.validated.leaf_signature_key(),
        )
    }
}

/// An epoch-one, application-only in-memory group. Any MLS error spends it.
pub struct LocalStreamGroup<C: MlsConfig> {
    group: Option<SessionMlsGroup<C, TransientStorage>>,
    prefix: [u8; 47],
    peer: u32,
}

impl<C: MlsConfig> LocalStreamGroup<C> {
    // Both apply and import already checked the suite, distinct Basic identities,
    // closed capabilities and leaf extensions, and the caller checked ownership.
    fn checked(
        group: SessionMlsGroup<C, TransientStorage>,
        lifetime: LeafLifetime,
        own: u32,
        guest_identity: &[u8; 32],
        guest_key: &[u8; 32],
    ) -> Result<Self, MlsAdapterError> {
        let tree = group.inner.export_tree();
        let [Some(Node::Leaf(host)), None, Some(Node::Leaf(guest))] = tree.nodes() else {
            return Err(MlsAdapterError::ProtocolRejected);
        };
        if group.epoch() != 1
            || group.inner.current_member_index() != own
            || !group.inner.context().extensions().is_empty()
            || !lifetime.matches(host)
            || !lifetime.matches(guest)
            || guest
                .signing_identity
                .credential
                .as_basic()
                .map(|c| c.identifier())
                != Some(guest_identity)
            || guest.signing_identity.signature_key.as_ref() != guest_key
        {
            return Err(MlsAdapterError::ProtocolRejected);
        }
        // MLS 1.0 PrivateMessage, 32-byte group ID, epoch 1, application, no AAD.
        let mut prefix = [0; 47];
        prefix[..5].copy_from_slice(&[0, 1, 0, 2, 32]);
        prefix[5..37].copy_from_slice(group.group_id());
        prefix[37..45].copy_from_slice(&1_u64.to_be_bytes());
        prefix[45] = 1;
        Ok(Self {
            group: Some(group),
            prefix,
            peer: if own == HOST { GUEST } else { HOST },
        })
    }

    /// Protects one bounded encoded body with the provider's default padding.
    pub fn encrypt(&mut self, body: &[u8]) -> Result<MlsWireMessage, MlsAdapterError> {
        let mut group = self.group.take().ok_or(MlsAdapterError::ProtocolRejected)?;
        if !(8..=MAX_BODY_BYTES).contains(&body.len()) {
            return Err(MlsAdapterError::ProtocolRejected);
        }
        let message = group.encrypt_application_message(body)?;
        if message.as_bytes().len() > MAX_WIRE_BYTES
            || !message.as_bytes().starts_with(&self.prefix)
        {
            return Err(MlsAdapterError::UnexpectedProviderOutput);
        }
        self.group = Some(group);
        Ok(message)
    }

    /// Checks the full fixed prefix before MLS decoding. Only an authenticated
    /// application from the peer can reach the caller's body decoder.
    pub fn decrypt(&mut self, bytes: &[u8]) -> Result<Vec<u8>, MlsAdapterError> {
        let mut group = self.group.take().ok_or(MlsAdapterError::ProtocolRejected)?;
        if bytes.len() > MAX_WIRE_BYTES || !bytes.starts_with(&self.prefix) {
            return Err(MlsAdapterError::ProtocolRejected);
        }
        let message = decode_exact(bytes).map_err(|_| MlsAdapterError::ProtocolRejected)?;
        let ReceivedMessage::ApplicationMessage(application) = group
            .inner
            .process_incoming_message(message)
            .map_err(|_| MlsAdapterError::ProtocolRejected)?
        else {
            return Err(MlsAdapterError::ProtocolRejected);
        };
        if application.sender_index != self.peer
            || !application.authenticated_data.is_empty()
            || !(8..=MAX_BODY_BYTES).contains(&application.data().len())
        {
            return Err(MlsAdapterError::ProtocolRejected);
        }
        self.group = Some(group);
        Ok(application.data().to_vec())
    }
}
