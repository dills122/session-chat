//! SEC-001. ADR 0033 allows one owner at each transient identity transition.
use std::{sync::Barrier, thread};

use session_crypto_mls::{
    MlsAdapterError, SessionGroupId, WelcomeMessage, create_client, create_key_package_validator,
};

const NOW: u64 = 1_800_000_000;

fn one_winner(attempt: impl Fn(usize) -> Result<(), MlsAdapterError> + Sync) {
    let start = Barrier::new(2);
    thread::scope(|scope| {
        let first = scope.spawn(|| {
            start.wait();
            attempt(0)
        });
        start.wait();
        let second = attempt(1);
        let first = first.join().unwrap();
        assert!(matches!(
            (first, second),
            (Ok(()), Err(MlsAdapterError::ProtocolRejected))
                | (Err(MlsAdapterError::ProtocolRejected), Ok(()))
        ));
    });
}

#[derive(Clone, Copy)]
enum Role {
    Host,
    Guest,
}

#[test]
fn competing_roles_cannot_share_a_fresh_identity() -> Result<(), MlsAdapterError> {
    use Role::{Guest, Host};
    for roles in [[Host, Host], [Host, Guest], [Guest, Host], [Guest, Guest]] {
        let client = create_client()?;
        let group_ids = [SessionGroupId::new([1; 32])?, SessionGroupId::new([2; 32])?];
        one_winner(|index| match roles[index] {
            Host => client.create_group(group_ids[index], NOW).map(drop),
            Guest => client.generate_key_package(NOW).map(drop),
        });
        assert!(matches!(
            client.generate_key_package(NOW),
            Err(MlsAdapterError::ProtocolRejected)
        ));
        assert!(matches!(
            client.create_group(SessionGroupId::new([3; 32])?, NOW),
            Err(MlsAdapterError::ProtocolRejected)
        ));
    }
    Ok(())
}

#[test]
fn issued_package_allows_only_one_join_even_with_two_valid_copies() -> Result<(), MlsAdapterError> {
    let inviter = create_client()?;
    let joiner = create_client()?;
    let package = joiner.generate_key_package(NOW)?;
    let validated = create_key_package_validator().validate_key_package(package.as_bytes(), NOW)?;
    let mut host = inviter.create_group(SessionGroupId::new([4; 32])?, NOW)?;
    let welcome = host.prepare_add(validated, NOW)?.apply()?.into_welcome();
    one_winner(|_| {
        let guest = joiner.join_group(WelcomeMessage::from_bytes(welcome.as_bytes())?, NOW)?;
        assert_eq!(guest.member_count(), 2);
        Ok(())
    });
    assert!(matches!(
        joiner.join_group(welcome, NOW),
        Err(MlsAdapterError::ProtocolRejected)
    ));
    Ok(())
}
