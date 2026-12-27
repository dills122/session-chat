use super::*;
use session_crypto_mls::{
    LocalStreamGuest, SessionMlsConfig, create_local_stream_guest, create_local_stream_host,
};

#[derive(Clone, Copy)]
enum Change {
    None,
    Package,
    Reference,
    Identity,
    Leaf,
}

fn stream_fixture(
    guest: &LocalStreamGuest<impl SessionMlsConfig>,
    issue: u64,
    end: u64,
    change: Change,
) -> ApprovalFixture {
    let hpke = AwsLcInvitationJoinProtector::new();
    let mut registry = InvitationRegistry::new(InvitationPolicy::new(600, 5, 1).unwrap());
    let generated = hpke
        .generate_local_stream_invitation(NOW, NOW + 600)
        .unwrap();
    let issued = registry.issue_local_stream(generated, NOW, NOW).unwrap();
    let validated = registry
        .validate_local_stream_descriptor(&issued.encode_canonical().unwrap(), NOW, NOW)
        .unwrap();
    let signed = validated.invitation();
    let exact = guest.validated();
    let mut bytes = guest.key_package().as_bytes().to_vec();
    let mut reference = *exact.key_package_reference();
    let mut identity = *exact.credential_identity();
    let mut leaf = *exact.leaf_signature_key();
    match change {
        Change::None => {}
        Change::Package => bytes[0] ^= 1,
        Change::Reference => reference[0] ^= 1,
        Change::Identity => identity[0] ^= 1,
        Change::Leaf => leaf = *signed.inviter_verifying_key(),
    }
    let request = CapabilityJoinRequest::new_local_stream(
        InvitationJoinBinding::new(
            *signed.invitation_id(),
            *signed.join_challenge(),
            *signed.invitation_key_id(),
            *signed.inviter_verifying_key(),
        )
        .unwrap(),
        JoinRequestBinding::new(REQUEST_ID, issue, end, NONCE).unwrap(),
        MlsKeyPackageBinding::new(reference, bytes, identity, leaf).unwrap(),
        LocalWelcomeDepositEndpoint::new_local_stream(
            [1; 16],
            [2; 16],
            DepositCapability::new([3; 32]).unwrap(),
            end,
        )
        .unwrap(),
    )
    .unwrap();
    let sealed = hpke.seal_local_stream_request(signed, &request).unwrap();
    let opened = hpke
        .open_local_stream_request(issued.private_key(), issued.invitation(), &sealed)
        .unwrap();
    ApprovalFixture {
        registry,
        validated,
        opened,
        invitation_id: *issued.invitation_id(),
        key_package_reference: *exact.key_package_reference(),
    }
}

#[test]
fn local_stream_checks_before_either_reservation() {
    use Change::*;
    for (change, start, length, elapsed, leaf_offset) in [
        (None, 6, 120, 2, 0), // U + 6 fails even though guarded now is ahead.
        (None, 0, 121, 2, 0),
        (None, 0, 120, 120, 0),
        (None, 0, 120, 2, 1),
        (Package, 0, 120, 2, 0),
        (Reference, 0, 120, 2, 0),
        (Identity, 0, 120, 2, 0),
        (Leaf, 0, 120, 2, 0),
    ] {
        let guest = create_local_stream_guest(NOW + leaf_offset, NOW).unwrap();
        let mut f = stream_fixture(&guest, NOW + start, NOW + start + length, change);
        let mut verifier =
            CapabilityAdmissionVerifier::new(CapabilityAdmissionPolicy::new(600, 30, 1).unwrap());
        let now = NOW + elapsed;
        assert!(
            verifier
                .reserve_local_stream_for_approval(
                    &mut f.registry,
                    &f.validated,
                    f.opened,
                    now - 2,
                    now,
                )
                .is_err()
        );
        assert_eq!(verifier.pending_count(), 0);
        assert_eq!(
            f.registry.lifecycle(&f.invitation_id),
            Some(InvitationLifecycle::Available)
        );
    }
    let guest = create_local_stream_guest(NOW, NOW).unwrap();
    let f = stream_fixture(&guest, NOW, NOW + 120, None);
    let mut verifier = verifier();
    assert!(verifier.verify_and_reserve(f.opened, NOW).is_err());
    assert_eq!(verifier.pending_count(), 0);
    let mut old = approval_fixture();
    assert!(
        verifier
            .reserve_local_stream_for_approval(
                &mut old.registry,
                &old.validated,
                old.opened,
                NOW,
                NOW,
            )
            .is_err()
    );
    assert_eq!(verifier.pending_count(), 0);
    assert_eq!(
        old.registry.lifecycle(&old.invitation_id),
        Some(InvitationLifecycle::Available)
    );
}

#[test]
fn local_stream_only_commits_the_reviewed_candidate_before_the_end() {
    enum Step {
        Reject,
        Late,
        WrongProfile,
        WrongHost,
        Drop,
        Expire,
        Commit,
    }
    use Step::*;
    for step in [Reject, Late, WrongProfile, WrongHost, Drop, Expire, Commit] {
        let guest = create_local_stream_guest(NOW, NOW - 5).unwrap();
        let end = NOW + 125;
        let mut f = stream_fixture(&guest, NOW + 5, end, Change::None);
        let mut verifier = verifier();
        let mut pending = verifier
            .reserve_local_stream_for_approval(
                &mut f.registry,
                &f.validated,
                f.opened,
                NOW,
                NOW + 2,
            )
            .unwrap();
        assert!(pending.request().key_package() == guest.key_package().as_bytes());
        assert!(pending.key_package_reference() == guest.validated().key_package_reference());
        assert_eq!(pending.request().expires_at_unix_seconds(), end);
        let review = pending.take_review().unwrap();
        assert!(pending.take_review().is_none());
        let result = match step {
            Reject => verifier.decide_v2(&mut f.registry, pending, review.reject(), NOW + 2),
            Late => verifier.decide_v2(&mut f.registry, pending, review.approve(), end),
            _ => verifier.decide_v2(&mut f.registry, pending, review.approve(), NOW + 2),
        };
        match (step, result) {
            (Reject, Ok(CapabilityApprovalOutcome::Rejected))
            | (Late, Err(CapabilityAdmissionError::Rejected)) => {}
            (WrongProfile, Ok(CapabilityApprovalOutcome::Approved(approved))) => {
                let client = create_client().unwrap();
                let mut group = client.create_group(group_id(), NOW).unwrap();
                assert!(
                    verifier
                        .prepare_approved_add(&mut f.registry, approved, &mut group, NOW + 2)
                        .is_err()
                );
                assert_eq!(group.member_count(), 1);
                assert_eq!(group.epoch(), 0);
            }
            (step, Ok(CapabilityApprovalOutcome::Approved(approved))) => {
                let host = create_local_stream_host(if matches!(step, WrongHost) {
                    NOW + 1
                } else {
                    NOW
                })
                .unwrap();
                let staged =
                    verifier.prepare_local_stream_add(&mut f.registry, approved, host, NOW + 2);
                match step {
                    WrongHost => assert!(staged.is_err()),
                    Drop => drop(staged.unwrap()),
                    Expire => assert!(staged.unwrap().commit(end).is_err()),
                    Commit => {
                        let (_host, welcome) = staged.unwrap().commit(end - 1).unwrap();
                        guest.check_welcome(welcome).unwrap().join(end - 1).unwrap();
                        assert_eq!(
                            f.registry.lifecycle(&f.invitation_id),
                            Some(InvitationLifecycle::Consumed)
                        );
                        continue;
                    }
                    _ => panic!("unexpected approval"),
                }
            }
            _ => panic!("unexpected review outcome"),
        }
        assert_eq!(verifier.pending_count(), 0);
        assert_eq!(f.registry.record_count(), 0);
    }
}
