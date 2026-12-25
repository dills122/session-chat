//! SEC-002, SEC-006 and SEC-009. Two participants observe commits at different times.
use session_crypto_mls::{
    IncomingMessage, MlsAdapterError, MlsWireMessage, SessionGroupId, create_client,
    create_key_package_validator,
};

const NOW: u64 = 1_800_000_000;

#[test]
fn only_applied_and_delivered_commits_change_the_corresponding_participant()
-> Result<(), MlsAdapterError> {
    // Exhaust the apply/drop histories of two preparations, with and without
    // a post-removal message arriving ahead of the removal notice.
    for apply_mask in 0..4 {
        for early_message in [false, true] {
            history(apply_mask, early_message)?;
        }
    }
    Ok(())
}

fn history(apply_mask: u8, early_message: bool) -> Result<(), MlsAdapterError> {
    let inviter = create_client()?;
    let joiner = create_client()?;
    let mut host = inviter.create_group(SessionGroupId::new([7; 32])?, NOW)?;
    let package = joiner.generate_key_package(NOW)?;
    let validated = create_key_package_validator().validate_key_package(package.as_bytes(), NOW)?;
    let addition = host.prepare_add(validated, NOW)?.apply()?;
    let mut guest = joiner.join_group(addition.into_welcome(), NOW)?;

    let mut epoch = 1;
    for bit in [1, 2] {
        let update = host.prepare_epoch_update(NOW)?;
        if apply_mask & bit == 0 {
            drop(update);
        } else {
            let commit = update.apply()?.into_commit();
            let replay = MlsWireMessage::from_bytes(commit.as_bytes())?;
            assert_eq!((host.epoch(), guest.epoch()), (epoch + 1, epoch));
            let ahead = host.encrypt_application_message(b"ahead")?;
            assert!(matches!(
                guest.process_message(ahead),
                Err(MlsAdapterError::ProtocolRejected)
            ));
            assert_eq!((guest.epoch(), guest.member_count()), (epoch, 2));
            assert_eq!(
                guest.process_message(commit)?,
                IncomingMessage::EpochAdvanced
            );
            epoch += 1;
            assert!(matches!(
                guest.process_message(replay),
                Err(MlsAdapterError::ProtocolRejected)
            ));
        }
        assert_eq!((host.epoch(), guest.epoch()), (epoch, epoch));
        assert_eq!((host.member_count(), guest.member_count()), (2, 2));
        let live = guest.encrypt_application_message(b"live")?;
        assert!(
            matches!(host.process_message(live)?, IncomingMessage::Application(body) if body == b"live")
        );
    }

    drop(host.prepare_remove_peer(NOW)?);
    assert_eq!((host.epoch(), host.member_count()), (epoch, 2));
    let notice = host.prepare_remove_peer(NOW)?.apply()?.into_commit();
    let repeat = MlsWireMessage::from_bytes(notice.as_bytes())?;
    assert_eq!((host.epoch(), host.member_count()), (epoch + 1, 1));
    if early_message {
        let early = host.encrypt_application_message(b"after")?;
        assert!(matches!(
            guest.process_message(early),
            Err(MlsAdapterError::ProtocolRejected)
        ));
    }
    assert_eq!((guest.epoch(), guest.member_count()), (epoch, 2));
    assert_eq!(guest.process_message(notice)?, IncomingMessage::Removed);
    for message in [repeat, host.encrypt_application_message(b"later")?] {
        assert!(matches!(
            guest.process_message(message),
            Err(MlsAdapterError::ProtocolRejected)
        ));
        assert!(matches!(
            guest.encrypt_application_message(b"reply"),
            Err(MlsAdapterError::ProtocolRejected)
        ));
    }
    assert_eq!((host.epoch(), host.member_count()), (epoch + 1, 1));
    Ok(())
}
