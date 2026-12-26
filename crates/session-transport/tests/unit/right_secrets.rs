//! SEC-003. A receive or acknowledgement right needs its own secret.
//!
//! Callers cannot build these rights, so only a unit test can present the
//! correct owner, mailbox, expiry and delivery with a wrong secret. Snapshots
//! read the stored records directly and never change them. Assertions name the
//! wrong secret by its source and never print a value.

use session_protocol::{LocalWelcomeDepositEndpoint, OpaqueEnvelope};

use crate::{
    CAPABILITY_BYTES, DIGEST_BYTES, DeliveryId, IDENTIFIER_BYTES, LocalMailboxPolicy,
    LocalMemoryWelcomeTransport, LocalTransportError, LocalWelcomeAcknowledgementCapability,
    LocalWelcomeReceiveCapability,
};

const NOW: u64 = 1_700_000_000;
const LETTER_EXPIRY: u64 = NOW + 60;
const MAILBOX_EXPIRY: u64 = NOW + 120;

type Secret = [u8; CAPABILITY_BYTES];
type Rights = (
    LocalWelcomeDepositEndpoint,
    LocalWelcomeReceiveCapability,
    LocalWelcomeAcknowledgementCapability,
);

/// Everything the owner stores for a mailbox. Without `Debug` it cannot be printed.
#[derive(PartialEq)]
struct StoredMailbox {
    id: [u8; IDENTIFIER_BYTES],
    expiry: u64,
    commitments: [[u8; DIGEST_BYTES]; 3],
    accepted: Option<StoredLetter>,
}

#[derive(PartialEq)]
struct StoredLetter {
    id: [u8; IDENTIFIER_BYTES],
    digest: [u8; DIGEST_BYTES],
    delivery: DeliveryId,
    envelope: Option<OpaqueEnvelope>,
}

fn stored(owner: &LocalMemoryWelcomeTransport) -> Vec<StoredMailbox> {
    owner
        .mailboxes
        .iter()
        .map(|(id, record)| StoredMailbox {
            id: *id,
            expiry: record.expires_at_unix_seconds,
            commitments: [
                record.deposit_digest,
                record.receive_digest,
                record.acknowledgement_digest,
            ],
            accepted: record.accepted.as_ref().map(|accepted| StoredLetter {
                id: accepted.envelope_id,
                digest: accepted.envelope_digest,
                delivery: accepted.delivery_id,
                envelope: accepted.envelope.clone(),
            }),
        })
        .collect()
}

/// One owner with two mailboxes. The second supplies a secret that is genuine
/// for the same kind of right, but in another mailbox.
struct Fixture {
    owner: LocalMemoryWelcomeTransport,
    own: Rights,
    sibling: Rights,
}

impl Fixture {
    fn new() -> Self {
        let policy = LocalMailboxPolicy::new(MAILBOX_EXPIRY - NOW, 2).expect("valid policy");
        let mut owner = LocalMemoryWelcomeTransport::new(policy).expect("create synthetic owner");
        let [own, sibling] = [(); 2].map(|()| {
            owner
                .create_welcome_mailbox(MAILBOX_EXPIRY, NOW)
                .expect("create synthetic mailbox")
                .into_parts()
        });
        Self {
            owner,
            own,
            sibling,
        }
    }

    fn deposit(&mut self) -> DeliveryId {
        self.owner
            .deposit(&self.own.0, letter(), NOW)
            .expect("deposit synthetic letter")
    }

    fn receive_with(&self, secret: Secret) -> LocalWelcomeReceiveCapability {
        let own = &self.own.1;
        LocalWelcomeReceiveCapability::new(
            *own.transport_instance_id(),
            *own.mailbox_id(),
            secret,
            own.expires_at_unix_seconds(),
        )
    }

    fn acknowledgement_with(&self, secret: Secret) -> LocalWelcomeAcknowledgementCapability {
        let own = &self.own.2;
        LocalWelcomeAcknowledgementCapability::new(
            *own.transport_instance_id(),
            *own.mailbox_id(),
            secret,
            own.expires_at_unix_seconds(),
        )
    }

    fn assert_receive_refused(&mut self, now: u64) {
        for (source, secret) in [
            ("deposit", *self.own.0.deposit_capability().expose_secret()),
            ("acknowledgement", *self.own.2.expose_secret()),
            ("sibling", *self.sibling.1.expose_secret()),
            (
                "one changed bit",
                one_bit_changed(self.own.1.expose_secret()),
            ),
        ] {
            let forged = self.receive_with(secret);
            let before = stored(&self.owner);
            let result = self.owner.receive(&forged, now);
            assert!(
                matches!(result, Err(LocalTransportError::Rejected)),
                "{source} secret was accepted for receive"
            );
            assert!(
                stored(&self.owner) == before,
                "a refused receive with the {source} secret changed the mailbox"
            );
        }
    }

    fn assert_acknowledgement_refused(&mut self, delivery: DeliveryId, now: u64) {
        for (source, secret) in [
            ("deposit", *self.own.0.deposit_capability().expose_secret()),
            ("receive", *self.own.1.expose_secret()),
            ("sibling", *self.sibling.2.expose_secret()),
            (
                "one changed bit",
                one_bit_changed(self.own.2.expose_secret()),
            ),
        ] {
            let forged = self.acknowledgement_with(secret);
            let before = stored(&self.owner);
            let result = self.owner.acknowledge(&forged, delivery, now);
            assert!(
                matches!(result, Err(LocalTransportError::Rejected)),
                "{source} secret was accepted for acknowledgement"
            );
            assert!(
                stored(&self.owner) == before,
                "a refused acknowledgement with the {source} secret changed the mailbox"
            );
        }
    }

    fn assert_delivers(&mut self, right: &LocalWelcomeReceiveCapability, delivery: DeliveryId) {
        let received = self
            .owner
            .receive(right, NOW)
            .expect("the valid right still works")
            .expect("the letter is still held");
        assert!(received.delivery_id() == &delivery, "delivery changed");
        assert!(received.envelope() == &letter(), "letter changed");
    }
}

fn letter() -> OpaqueEnvelope {
    OpaqueEnvelope::new([1; IDENTIFIER_BYTES], LETTER_EXPIRY, vec![2; 32])
        .expect("bounded synthetic letter")
}

fn one_bit_changed(secret: &Secret) -> Secret {
    let mut changed = *secret;
    changed[CAPABILITY_BYTES - 1] ^= 1;
    changed
}

#[test]
fn receive_requires_its_own_secret() {
    let mut fixture = Fixture::new();
    // Rebuilt with the real secret, so only the secret can cause a refusal.
    let valid = fixture.receive_with(*fixture.own.1.expose_secret());

    fixture.assert_receive_refused(NOW);
    assert!(fixture.owner.receive(&valid, NOW).unwrap().is_none());

    let delivery = fixture.deposit();
    fixture.assert_receive_refused(NOW);
    fixture.assert_delivers(&valid, delivery);
    fixture.assert_receive_refused(NOW);
    fixture.assert_delivers(&valid, delivery);

    // A receive may drop an expired letter, but only with the right secret.
    fixture.assert_receive_refused(LETTER_EXPIRY);
    assert!(
        fixture
            .owner
            .receive(&valid, LETTER_EXPIRY)
            .unwrap()
            .is_none()
    );
}

#[test]
fn acknowledgement_requires_its_own_secret() {
    let mut fixture = Fixture::new();
    let valid = fixture.acknowledgement_with(*fixture.own.2.expose_secret());
    let receive = fixture.receive_with(*fixture.own.1.expose_secret());

    let delivery = fixture.deposit();
    fixture.assert_acknowledgement_refused(delivery, NOW);
    fixture.assert_delivers(&receive, delivery);

    fixture
        .owner
        .acknowledge(&valid, delivery, NOW)
        .expect("the valid right still works");
    assert!(fixture.owner.receive(&receive, NOW).unwrap().is_none());

    fixture.assert_acknowledgement_refused(delivery, NOW);
    fixture
        .owner
        .acknowledge(&valid, delivery, NOW)
        .expect("the valid right can repeat its acknowledgement");
}
