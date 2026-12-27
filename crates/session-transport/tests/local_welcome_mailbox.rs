use session_protocol::{LocalWelcomeDepositEndpoint, OpaqueEnvelope, TransportProfile};
use session_transport::{
    DeliveryId, EnvelopeTransport, LocalMailboxPolicy, LocalMemoryWelcomeTransport,
    LocalTransportError, LocalWelcomeAcknowledgementCapability, LocalWelcomeReceiveCapability,
};

const NOW: u64 = 1_700_000_000;

fn test_transport(capacity: usize) -> LocalMemoryWelcomeTransport {
    LocalMemoryWelcomeTransport::new(
        LocalMailboxPolicy::new(300, capacity).expect("valid mailbox policy"),
    )
    .expect("create local transport")
}

fn envelope(id: u8, ciphertext: u8, expires_at: u64) -> OpaqueEnvelope {
    OpaqueEnvelope::new([id; 16], expires_at, vec![ciphertext; 32])
        .expect("bounded opaque envelope")
}

fn deposit_through_contract<T>(
    transport: &mut T,
    endpoint: &LocalWelcomeDepositEndpoint,
    envelope: OpaqueEnvelope,
) -> Result<DeliveryId, LocalTransportError>
where
    T: EnvelopeTransport<
            DepositEndpoint = LocalWelcomeDepositEndpoint,
            ReceiveCapability = LocalWelcomeReceiveCapability,
            AcknowledgementCapability = LocalWelcomeAcknowledgementCapability,
            Error = LocalTransportError,
        >,
{
    transport.deposit(endpoint, envelope, NOW)
}

#[test]
fn stream_profile_cannot_occupy_a_memory_mailbox_with_the_same_secret() {
    let mut transport = test_transport(1);
    let (deposit, receive, acknowledge) = transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .unwrap()
        .into_parts();
    // Change only the transport after the canonical array, version and object type.
    let mut bytes = zeroize::Zeroizing::new(deposit.encode_canonical().unwrap());
    assert_eq!(bytes[3], TransportProfile::LocalMemory as u8);
    bytes[3] = TransportProfile::LocalStream as u8;
    let stream = LocalWelcomeDepositEndpoint::decode_local_stream(&bytes).unwrap();
    assert!(matches!(
        deposit_through_contract(&mut transport, &stream, envelope(1, 2, NOW + 60)),
        Err(LocalTransportError::Rejected)
    ));
    assert!(transport.receive(&receive, NOW).unwrap().is_none());

    let welcome = envelope(3, 4, NOW + 60);
    let id = transport.deposit(&deposit, welcome.clone(), NOW).unwrap();
    let received = transport.receive(&receive, NOW).unwrap().unwrap();
    assert_eq!(received.delivery_id(), &id);
    assert_eq!(received.envelope(), &welcome);
    transport.acknowledge(&acknowledge, id, NOW).unwrap();
    assert!(transport.receive(&receive, NOW).unwrap().is_none());
}

#[test]
fn one_mailbox_uses_distinct_deposit_receive_and_acknowledgement_authorities() {
    let mut transport = test_transport(2);
    let mailbox = transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .expect("create bounded mailbox");
    let (deposit, receive, acknowledgement) = mailbox.into_parts();
    let expected = envelope(0x11, 0x21, NOW + 60);

    let delivery_id = deposit_through_contract(&mut transport, &deposit, expected.clone())
        .expect("deposit with sender authority");
    let received = transport
        .receive(&receive, NOW)
        .expect("receive with joiner authority")
        .expect("one envelope is retained");
    assert_eq!(received.delivery_id(), &delivery_id);
    assert_eq!(received.envelope(), &expected);

    transport
        .acknowledge(&acknowledgement, delivery_id, NOW)
        .expect("separate acknowledgement authority deletes delivery");
    assert!(
        transport
            .receive(&receive, NOW)
            .expect("mailbox remains readable")
            .is_none()
    );
}

#[test]
fn exact_retry_is_idempotent_and_never_resurrects_an_acknowledged_welcome() {
    let mut transport = test_transport(1);
    let (deposit, receive, acknowledgement) = transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .expect("create mailbox")
        .into_parts();
    let welcome = envelope(0x31, 0x41, NOW + 60);
    let first = transport
        .deposit(&deposit, welcome.clone(), NOW)
        .expect("first deposit succeeds");
    let retry = transport
        .deposit(&deposit, welcome.clone(), NOW)
        .expect("exact retry succeeds");
    assert_eq!(retry, first);

    transport
        .acknowledge(&acknowledgement, first, NOW)
        .expect("acknowledge once");
    transport
        .acknowledge(&acknowledgement, first, NOW)
        .expect("acknowledgement retry is idempotent");
    assert_eq!(
        transport
            .deposit(&deposit, welcome, NOW)
            .expect("deposit retry remains idempotent after acknowledgement"),
        first
    );
    assert!(
        transport
            .receive(&receive, NOW)
            .expect("mailbox remains readable")
            .is_none()
    );
}

#[test]
fn a_different_second_envelope_is_rejected_without_replacement() {
    let mut transport = test_transport(1);
    let (deposit, receive, _) = transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .expect("create mailbox")
        .into_parts();
    let first = envelope(0x51, 0x61, NOW + 60);
    let changed_same_id = envelope(0x51, 0x62, NOW + 60);
    let different_id = envelope(0x52, 0x63, NOW + 60);
    transport
        .deposit(&deposit, first.clone(), NOW)
        .expect("first deposit succeeds");

    assert_eq!(
        transport.deposit(&deposit, changed_same_id, NOW),
        Err(LocalTransportError::Rejected)
    );
    assert_eq!(
        transport.deposit(&deposit, different_id, NOW),
        Err(LocalTransportError::Rejected)
    );
    assert_eq!(
        transport
            .receive(&receive, NOW)
            .expect("receive original")
            .expect("original remains")
            .envelope(),
        &first
    );
}

#[test]
fn foreign_or_expired_authority_cannot_mutate_another_mailbox() {
    let mut transport = test_transport(2);
    let (deposit_a, receive_a, acknowledgement_a) = transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .expect("create mailbox A")
        .into_parts();
    let (_, receive_b, acknowledgement_b) = transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .expect("create mailbox B")
        .into_parts();
    let welcome = envelope(0x71, 0x72, NOW + 60);
    let mut foreign_transport = test_transport(1);
    let (foreign_deposit, _, _) = foreign_transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .expect("create foreign mailbox")
        .into_parts();

    assert_eq!(
        transport.deposit(&foreign_deposit, welcome.clone(), NOW),
        Err(LocalTransportError::Rejected)
    );
    let delivery = transport
        .deposit(&deposit_a, welcome.clone(), NOW)
        .expect("deposit into A");

    assert!(
        transport
            .receive(&receive_b, NOW)
            .expect("B remains readable")
            .is_none()
    );
    assert_eq!(
        transport.acknowledge(&acknowledgement_b, delivery, NOW),
        Err(LocalTransportError::Rejected)
    );
    assert_eq!(
        transport
            .receive(&receive_a, NOW)
            .expect("A remains readable")
            .expect("A delivery remains")
            .envelope(),
        &welcome
    );
    assert_eq!(
        transport.acknowledge(&acknowledgement_a, delivery, NOW + 120),
        Err(LocalTransportError::Rejected)
    );
}

#[test]
fn mailbox_and_envelope_bounds_fail_before_storage_mutation() {
    assert_eq!(
        LocalMailboxPolicy::new(0, 1),
        Err(LocalTransportError::InvalidPolicy)
    );
    assert_eq!(
        LocalMailboxPolicy::new(300, 0),
        Err(LocalTransportError::InvalidPolicy)
    );
    let mut transport = test_transport(1);
    assert!(matches!(
        transport.create_welcome_mailbox(NOW + 301, NOW),
        Err(LocalTransportError::Rejected)
    ));
    assert_eq!(transport.mailbox_count(), 0);
    let (deposit, receive, _) = transport
        .create_welcome_mailbox(NOW + 120, NOW)
        .expect("create bounded mailbox")
        .into_parts();

    assert_eq!(
        transport.deposit(&deposit, envelope(0x81, 0x82, NOW), NOW),
        Err(LocalTransportError::Rejected)
    );
    assert_eq!(
        transport.deposit(&deposit, envelope(0x83, 0x84, NOW + 121), NOW),
        Err(LocalTransportError::Rejected)
    );
    assert!(
        transport
            .receive(&receive, NOW)
            .expect("mailbox remains readable")
            .is_none()
    );
    assert!(matches!(
        transport.create_welcome_mailbox(NOW + 120, NOW),
        Err(LocalTransportError::CapacityExceeded)
    ));
}

// SEC-003. Give each owner the same envelope. Only the correct combination
// of transport, right and delivery may consume its copy.
#[test]
fn identical_envelopes_do_not_transfer_authority_between_owners() {
    let mut owners = [test_transport(1), test_transport(1)];
    let rights = owners.each_mut().map(|owner| {
        owner
            .create_welcome_mailbox(NOW + 120, NOW)
            .unwrap()
            .into_parts()
    });
    let shared = envelope(0x31, 0x42, NOW + 60);
    let ids = std::array::from_fn::<_, 2, _>(|i| {
        EnvelopeTransport::deposit(&mut owners[i], &rights[i].0, shared.clone(), NOW).unwrap()
    });

    for (i, owner) in owners.iter_mut().enumerate() {
        let other = 1 - i;
        let (foreign_deposit, foreign_receive, foreign_ack) = &rights[other];
        assert_eq!(
            EnvelopeTransport::deposit(owner, foreign_deposit, shared.clone(), NOW),
            Err(LocalTransportError::Rejected)
        );
        assert!(matches!(
            EnvelopeTransport::receive(owner, foreign_receive, NOW),
            Err(LocalTransportError::Rejected)
        ));
        for (right, delivery) in [
            (foreign_ack, ids[i]),
            (foreign_ack, ids[other]),
            (&rights[i].2, ids[other]),
        ] {
            assert_eq!(
                EnvelopeTransport::acknowledge(owner, right, delivery, NOW),
                Err(LocalTransportError::Rejected)
            );
        }
    }

    for (i, owner) in owners.iter_mut().enumerate() {
        let (_, receive, ack) = &rights[i];
        let retained = EnvelopeTransport::receive(owner, receive, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(retained.delivery_id(), &ids[i]);
        assert!(retained.envelope() == &shared);
        EnvelopeTransport::acknowledge(owner, ack, ids[i], NOW).unwrap();
        assert!(
            EnvelopeTransport::receive(owner, receive, NOW)
                .unwrap()
                .is_none()
        );
    }
}
