//! Synthetic, in-memory controls for the proposed (2,2) MLS boundary.

use session_crypto_mls::{
    LocalStreamGroup, LocalStreamGuest, MlsAdapterError, SessionGroupId, SessionMlsConfig,
    ValidatedKeyPackage, WelcomeMessage, create_client, create_key_package_validator,
    create_local_stream_guest, create_local_stream_host,
};

const ISSUE: u64 = 2_000_000_000;
const READY: &[u8] = &[0x87, 1, 6, 2, 2, 0, 1, 0x40];
const CLOSE: &[u8] = &[0x87, 1, 6, 2, 2, 0, 3, 0x40];

fn validate(guest: &LocalStreamGuest<impl SessionMlsConfig>) -> ValidatedKeyPackage {
    let validated = create_key_package_validator()
        .validate_local_stream_key_package(guest.key_package().as_bytes(), ISSUE, ISSUE)
        .expect("host validates guest");
    assert!(validated.key_package_reference() == guest.validated().key_package_reference());
    assert!(validated.credential_identity() == guest.validated().credential_identity());
    assert!(validated.leaf_signature_key() == guest.validated().leaf_signature_key());
    validated
}

fn pair() -> Result<
    (
        LocalStreamGroup<impl SessionMlsConfig>,
        LocalStreamGroup<impl SessionMlsConfig>,
    ),
    MlsAdapterError,
> {
    let guest = create_local_stream_guest(ISSUE, ISSUE - 5)?;
    let (host, welcome) = create_local_stream_host(ISSUE)?.stage_add(validate(&guest), ISSUE)?;
    Ok((host, guest.check_welcome(welcome)?.join(ISSUE - 5)?))
}

#[test]
fn local_stream_fresh_pairs_exchange_at_skew_limit() -> Result<(), MlsAdapterError> {
    let mut previous = None;
    for _ in 0..2 {
        let (mut host, mut guest) = pair()?;
        let ready = guest.encrypt(READY)?;
        let bytes = ready.as_bytes();
        assert_eq!(&bytes[..5], &[0, 1, 0, 2, 32]);
        let id = &bytes[5..37];
        assert!(id != [0; 32] && previous.as_deref() != Some(id));
        previous = Some(id.to_vec());
        assert_eq!(&bytes[37..47], &[0, 0, 0, 0, 0, 0, 0, 1, 1, 0]);
        assert!(host.decrypt(bytes)? == READY);
        let close = host.encrypt(CLOSE)?;
        assert!(guest.decrypt(close.as_bytes())? == CLOSE);
        assert!(host.decrypt(bytes).is_err(), "replay");
        assert!(host.encrypt(CLOSE).is_err(), "spent after failure");
    }
    Ok(())
}

#[test]
fn local_stream_exact_package_cannot_cross_profiles_or_issue_times() -> Result<(), MlsAdapterError>
{
    let guest = create_local_stream_guest(ISSUE, ISSUE)?;
    let validator = create_key_package_validator();
    let bytes = guest.key_package().as_bytes();
    for issue in [ISSUE - 1, ISSUE + 1, 4, u64::MAX - 3_594] {
        assert!(
            validator
                .validate_local_stream_key_package(bytes, issue, ISSUE)
                .is_err()
        );
    }
    for time in [ISSUE - 6, ISSUE + 3_596] {
        assert!(
            validator
                .validate_local_stream_key_package(bytes, ISSUE, time)
                .is_err()
        );
    }
    let mut bad_header = bytes.to_vec();
    bad_header[1] = 2;
    assert!(
        validator
            .validate_local_stream_key_package(&bad_header, ISSUE, ISSUE)
            .is_err()
    );
    let ordinary = validator.validate_key_package(bytes, ISSUE)?;
    assert!(
        create_local_stream_host(ISSUE)?
            .stage_add(ordinary, ISSUE)
            .is_err()
    );
    assert!(
        create_local_stream_host(ISSUE + 1)?
            .stage_add(validate(&guest), ISSUE)
            .is_err()
    );
    let mut group = create_client()?.create_group(SessionGroupId::new([1; 32])?, ISSUE)?;
    assert!(group.prepare_add(validate(&guest), ISSUE).is_err());
    assert_eq!(group.epoch(), 0);
    Ok(())
}

#[test]
fn local_stream_recipient_checked_before_import() -> Result<(), MlsAdapterError> {
    let guest = create_local_stream_guest(ISSUE, ISSUE)?;
    let (_, welcome) = create_local_stream_host(ISSUE)?.stage_add(validate(&guest), ISSUE)?;
    let copy = WelcomeMessage::from_bytes(welcome.as_bytes())?;
    assert!(
        create_local_stream_guest(ISSUE, ISSUE)?
            .check_welcome(copy)
            .is_err()
    );
    let mut truncated = welcome.as_bytes().to_vec();
    truncated.pop();
    assert!(
        guest
            .check_welcome(WelcomeMessage::from_bytes(&truncated)?)
            .is_err()
    );
    Ok(())
}

#[test]
fn local_stream_refuses_updates_before_or_after_join() -> Result<(), MlsAdapterError> {
    // The ordinary adapter can make valid updates. The stream API cannot.
    for update_before_add in [false, true] {
        let mut host = create_client()?.create_group(SessionGroupId::new([2; 32])?, ISSUE - 5)?;
        if update_before_add {
            host.prepare_epoch_update(ISSUE)?.apply()?;
        }
        let guest = create_local_stream_guest(ISSUE, ISSUE)?;
        let package = create_key_package_validator()
            .validate_key_package(guest.key_package().as_bytes(), ISSUE)?;
        let welcome = host.prepare_add(package, ISSUE)?.apply()?.into_welcome();
        let joined = guest.check_welcome(welcome)?.join(ISSUE);
        if update_before_add {
            assert_eq!(host.epoch(), 2);
            assert!(joined.is_err());
        } else {
            let mut joined = joined?;
            let commit = host.prepare_epoch_update(ISSUE)?.apply()?;
            assert!(joined.decrypt(commit.commit().as_bytes()).is_err());
            assert!(joined.encrypt(READY).is_err());
        }
    }
    Ok(())
}

#[test]
fn local_stream_wrong_header_or_trailing_data_spends_group() -> Result<(), MlsAdapterError> {
    for index in [1, 3, 4, 5, 36, 44, 45, 46]
        .into_iter()
        .map(Some)
        .chain([None])
    {
        let (mut host, mut guest) = pair()?;
        let ready = guest.encrypt(READY)?;
        let mut changed = ready.as_bytes().to_vec();
        if let Some(index) = index {
            changed[index] ^= 1;
        } else {
            changed.push(0);
        }
        assert!(host.decrypt(&changed).is_err());
        assert!(host.decrypt(ready.as_bytes()).is_err());
    }
    Ok(())
}
