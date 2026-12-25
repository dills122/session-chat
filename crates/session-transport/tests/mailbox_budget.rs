//! SEC-008 and SEC-009. The mailbox lifetime, not payload presence, owns the slot.
use session_protocol::OpaqueEnvelope;
use session_transport::{LocalMailboxPolicy, LocalMemoryWelcomeTransport, LocalTransportError};

const NOW: u64 = 1_800_000_000;

fn assert_full(owner: &mut LocalMemoryWelcomeTransport, capacity: usize, now: u64) {
    assert!(matches!(
        owner.create_welcome_mailbox(NOW + 30, now),
        Err(LocalTransportError::CapacityExceeded)
    ));
    assert_eq!(owner.mailbox_count(), capacity);
}

#[test]
fn only_mailbox_expiry_releases_capacity_and_stale_rights_stay_retired() {
    // Every subset of acknowledgements for one, two and three live slots.
    for capacity in 1..=3 {
        for ack_mask in 0..(1 << capacity) {
            exercise(capacity, ack_mask);
        }
    }
}

fn exercise(capacity: usize, ack_mask: usize) {
    let policy = LocalMailboxPolicy::new(30, capacity).unwrap();
    let mut owner = LocalMemoryWelcomeTransport::new(policy).unwrap();
    let mut slots = Vec::new();
    for index in 0..capacity {
        let deadline = NOW + 3 + index as u64;
        let (deposit, receive, ack) = owner
            .create_welcome_mailbox(deadline, NOW)
            .unwrap()
            .into_parts();
        let body = OpaqueEnvelope::new([1; 16], NOW + 2, vec![2; 32]).unwrap();
        let id = owner.deposit(&deposit, body, NOW).unwrap();
        if ack_mask & (1 << index) != 0 {
            owner.acknowledge(&ack, id, NOW).unwrap();
        }
        slots.push((deadline, receive, ack, id));
        assert_eq!(owner.mailbox_count(), index + 1);
    }
    assert_full(&mut owner, capacity, NOW + 1);
    for (index, (_, receive, _, id)) in slots.iter().enumerate() {
        let retained = owner.receive(receive, NOW + 1).unwrap();
        let expected = (ack_mask & (1 << index) == 0).then_some(id);
        assert_eq!(retained.as_ref().map(|item| item.delivery_id()), expected);
    }
    for (_, receive, _, _) in &slots {
        assert!(owner.receive(receive, NOW + 2).unwrap().is_none());
    }
    assert_full(&mut owner, capacity, NOW + 2);

    for (deadline, receive, ack, id) in slots {
        // Each deadline frees exactly one slot. Refill it immediately.
        let replacement = owner.create_welcome_mailbox(NOW + 30, deadline).unwrap();
        let (new_deposit, new_receive, _) = replacement.into_parts();
        let fresh = OpaqueEnvelope::new([1; 16], NOW + 20, vec![3; 32]).unwrap();
        let new_id = owner.deposit(&new_deposit, fresh, deadline).unwrap();
        assert_full(&mut owner, capacity, deadline);
        assert!(matches!(
            owner.receive(&receive, deadline),
            Err(LocalTransportError::Rejected)
        ));
        for selected in [id, new_id] {
            assert_eq!(
                owner.acknowledge(&ack, selected, deadline),
                Err(LocalTransportError::Rejected)
            );
        }
        assert_eq!(
            owner
                .receive(&new_receive, deadline)
                .unwrap()
                .unwrap()
                .delivery_id(),
            &new_id
        );
    }
}
