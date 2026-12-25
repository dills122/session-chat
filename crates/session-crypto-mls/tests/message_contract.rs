//! SEC-004, SEC-006 and SEC-008. An established pair is the only provider fixture.
use session_crypto::{
    MAX_APPLICATION_MESSAGE_BYTES, MessageEvent, MessageSession, MessageSessionError,
    ProtectedMessage,
};
use session_crypto_mls::{SessionGroupId, create_client, create_key_package_validator};

#[test]
fn mls_pair_satisfies_the_two_party_message_contract() {
    const NOW: u64 = 1_800_000_000;
    let inviter = create_client().unwrap();
    let joiner = create_client().unwrap();
    let mut host = inviter
        .create_group(SessionGroupId::new([3; 32]).unwrap(), NOW)
        .unwrap();
    let package = joiner.generate_key_package(NOW).unwrap();
    let validated = create_key_package_validator()
        .validate_key_package(package.as_bytes(), NOW)
        .unwrap();
    let addition = host.prepare_add(validated, NOW).unwrap().apply().unwrap();
    let mut guest = joiner.join_group(addition.into_welcome(), NOW).unwrap();
    message_contract(&mut host, &mut guest);
}

// Keep the assertions independent of provider wire formats, constructors and errors.
fn message_contract(left: &mut dyn MessageSession, right: &mut dyn MessageSession) {
    let epoch = left.epoch();
    assert_eq!(right.epoch(), epoch);
    assert_eq!((left.member_count(), right.member_count()), (2, 2));
    exercise_direction(left, right, epoch);
    exercise_direction(right, left, epoch);
}

fn exercise_direction(
    sender: &mut dyn MessageSession,
    receiver: &mut dyn MessageSession,
    epoch: u64,
) {
    let oversized = vec![7; MAX_APPLICATION_MESSAGE_BYTES + 1];
    assert!(matches!(
        sender.protect_application_message(&oversized),
        Err(MessageSessionError::InputTooLarge)
    ));
    assert_eq!((sender.epoch(), sender.member_count()), (epoch, 2));

    // A synthetic marker checks for accidental pass-through of the body.
    // Its absence cannot establish confidentiality.
    let marker = b"synthetic application payload";
    for size in [
        MAX_APPLICATION_MESSAGE_BYTES,
        MAX_APPLICATION_MESSAGE_BYTES - 1,
        marker.len(),
    ] {
        let mut body = vec![7; size];
        body[..marker.len()].copy_from_slice(marker);
        let wire = sender.protect_application_message(&body).unwrap();
        assert!(!wire.as_bytes().windows(marker.len()).any(|w| w == marker));
        let duplicate = ProtectedMessage::from_bytes(wire.as_bytes()).unwrap();
        assert!(matches!(receiver.process_protected_message(wire),
            Ok(MessageEvent::Application(plaintext)) if plaintext.as_bytes() == body));
        assert!(matches!(
            receiver.process_protected_message(duplicate),
            Err(MessageSessionError::Rejected)
        ));
        assert_eq!((sender.epoch(), sender.member_count()), (epoch, 2));
        assert_eq!((receiver.epoch(), receiver.member_count()), (epoch, 2));
    }
}
