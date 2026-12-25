//! SEC-003. Route valid traffic between two independent conversations at the same epoch.
use session_crypto::{MessageEvent, MessageSession, MessageSessionError, ProtectedMessage};
use session_crypto_mls::{SessionGroupId, create_client, create_key_package_validator};

const NOW: u64 = 1_800_000_000;

fn pair(tag: u8) -> (impl MessageSession, impl MessageSession) {
    let inviter = create_client().unwrap();
    let joiner = create_client().unwrap();
    let mut host = inviter
        .create_group(SessionGroupId::new([tag; 32]).unwrap(), NOW)
        .unwrap();
    let package = joiner.generate_key_package(NOW).unwrap();
    let validated = create_key_package_validator()
        .validate_key_package(package.as_bytes(), NOW)
        .unwrap();
    let addition = host.prepare_add(validated, NOW).unwrap().apply().unwrap();
    let guest = joiner.join_group(addition.into_welcome(), NOW).unwrap();
    (host, guest)
}

fn deliver(receiver: &mut dyn MessageSession, message: ProtectedMessage, expected: &[u8]) {
    assert!(matches!(receiver.process_protected_message(message),
        Ok(MessageEvent::Application(body)) if body.as_bytes() == expected));
}

fn misroute_then_deliver(
    sender: &mut dyn MessageSession,
    intended: &mut dyn MessageSession,
    other: &mut dyn MessageSession,
    body: &[u8],
) {
    let message = sender.protect_application_message(body).unwrap();
    let copy = ProtectedMessage::from_bytes(message.as_bytes()).unwrap();
    assert!(matches!(
        other.process_protected_message(copy),
        Err(MessageSessionError::Rejected)
    ));
    assert_eq!((other.epoch(), other.member_count()), (1, 2));
    deliver(intended, message, body);
}

#[test]
fn wrong_conversation_never_consumes_the_next_valid_message() {
    let (mut host_a, mut guest_a) = pair(1);
    let (mut host_b, mut guest_b) = pair(2);
    // Alternate which receiver sees a foreign message before its own first or next message.
    misroute_then_deliver(&mut host_a, &mut guest_a, &mut guest_b, b"first A");
    misroute_then_deliver(&mut host_b, &mut guest_b, &mut guest_a, b"first B");
    misroute_then_deliver(&mut guest_b, &mut host_b, &mut host_a, b"reply B");
    misroute_then_deliver(&mut guest_a, &mut host_a, &mut host_b, b"reply A");
    let last_a = host_a.protect_application_message(b"last A").unwrap();
    deliver(&mut guest_a, last_a, b"last A");
    drop((host_a, guest_a));
    let next = host_b.protect_application_message(b"still B").unwrap();
    deliver(&mut guest_b, next, b"still B");
    let reply = guest_b.protect_application_message(b"reply").unwrap();
    deliver(&mut host_b, reply, b"reply");
}
