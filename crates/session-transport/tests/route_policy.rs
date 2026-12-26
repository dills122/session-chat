//! Local route decisions from `docs/plans/POLICY_BEFORE_CONTACT.md`.
//!
//! The decision is pure. Endpoint and peer effects are counted where the
//! terminal roles start, in `sessionctl`.

use session_transport::{
    AdapterExecutionV1, AdapterId, AdapterLimitsV1, AdapterManifestV1, AdapterOperationsV1,
    AdapterVersionV1, BackgroundWorkV1, BindingFingerprint, EgressDeclarationV1, InternalRetryV1,
    InvitationRouteV1, LocalRoutePolicyV1, ProviderRouteV1, RealmRouteV1, RouteInputsV1,
    RouteRefusalV1, TransportProfileId, decide_retry_v1, decide_route_v1,
};

use TransportProfileId::{FastV1, LocalV1, OffGridV1, PrivateInteractiveV1, PrivateMixnetV1};

const NOW: u64 = 1_700_000_000;
const PROFILES: [TransportProfileId; 5] = [
    LocalV1,
    FastV1,
    PrivateInteractiveV1,
    PrivateMixnetV1,
    OffGridV1,
];
const OPERATOR_A: u8 = 0xa1;
const OPERATOR_B: u8 = 0xb2;

fn operator(value: u8) -> BindingFingerprint {
    BindingFingerprint::from_bytes([value; 32]).expect("nonzero configuration")
}

/// The reviewed shape for `LocalV1`. Every other profile gets the Fast shape,
/// which is the most a mislabelled provider could offer.
fn manifest(profile: TransportProfileId, egress: EgressDeclarationV1) -> AdapterManifestV1 {
    let (batch, cursor, background) = if profile == LocalV1 {
        (4 * 1024 * 1024, 0, BackgroundWorkV1::None)
    } else {
        (192 * 1024, 40, BackgroundWorkV1::Declared)
    };
    AdapterManifestV1::new(
        1,
        AdapterId::new("session-chat.adapter.synthetic.v1").expect("adapter ID"),
        AdapterVersionV1::new("0.1.0").expect("adapter version"),
        profile,
        AdapterLimitsV1::new(65_536, batch, 64, cursor).expect("bounded limits"),
        AdapterOperationsV1::DepositPollAcknowledge,
        InternalRetryV1::CoordinatorOnly,
        egress,
        background,
        AdapterExecutionV1::InProcess,
        1,
    )
    .expect("structurally valid manifest")
}

fn provider(profile: TransportProfileId, operator_id: u8) -> ProviderRouteV1 {
    let egress = if profile == LocalV1 {
        EgressDeclarationV1::None
    } else {
        EgressDeclarationV1::AmbientNetwork
    };
    ProviderRouteV1::new(manifest(profile, egress), operator(operator_id))
}

/// K1. Each refusal below changes only the inputs its row names.
fn fast() -> RouteInputsV1 {
    RouteInputsV1 {
        local: Some(LocalRoutePolicyV1::require(FastV1)),
        realm: RealmRouteV1::NotRequired,
        invitation: InvitationRouteV1::Silent,
        provider: Some(provider(FastV1, OPERATOR_A)),
        now_unix_seconds: Some(NOW),
    }
}

fn private() -> Option<LocalRoutePolicyV1> {
    Some(LocalRoutePolicyV1::require(PrivateInteractiveV1))
}

#[test]
fn an_explicit_fast_choice_is_permitted_and_bound_to_the_offered_route() {
    let permit = decide_route_v1(fast()).expect("K1");
    assert_eq!(permit.binding().profile(), FastV1);
    assert_eq!(
        permit.binding().configuration_fingerprint(),
        operator(OPERATOR_A).as_bytes()
    );
    assert_eq!(permit.binding().selected_at_unix_seconds(), NOW);
}

#[test]
fn each_conflict_row_refuses_for_its_own_reason() {
    use RouteRefusalV1 as Refusal;
    let rows: [(&str, RouteInputsV1, Refusal); 12] = [
        (
            "K2 private required, only Fast offered",
            RouteInputsV1 {
                local: private(),
                ..fast()
            },
            Refusal::ProviderIncompatible,
        ),
        (
            "K2 private required, nothing installed",
            RouteInputsV1 {
                local: private(),
                provider: None,
                ..fast()
            },
            Refusal::ProviderIncompatible,
        ),
        (
            "K3 trusted realm requires private",
            RouteInputsV1 {
                realm: RealmRouteV1::Requires(PrivateInteractiveV1),
                ..fast()
            },
            Refusal::RealmConflict,
        ),
        (
            "K4 and K7 required realm evidence is not established",
            RouteInputsV1 {
                realm: RealmRouteV1::Unverified,
                ..fast()
            },
            Refusal::RealmUnverified,
        ),
        (
            "K5 invitation says Fast is acceptable",
            RouteInputsV1 {
                local: private(),
                invitation: InvitationRouteV1::RestrictedTo(FastV1),
                ..fast()
            },
            Refusal::InvitationConflict,
        ),
        (
            "K6 invitation is restricted to private",
            RouteInputsV1 {
                invitation: InvitationRouteV1::RestrictedTo(PrivateInteractiveV1),
                ..fast()
            },
            Refusal::InvitationConflict,
        ),
        (
            "K8 Fast manifest does not declare its egress",
            RouteInputsV1 {
                provider: Some(ProviderRouteV1::new(
                    manifest(FastV1, EgressDeclarationV1::None),
                    operator(OPERATOR_A),
                )),
                ..fast()
            },
            Refusal::ProviderIncompatible,
        ),
        (
            "K8 local manifest declares wider egress",
            RouteInputsV1 {
                local: Some(LocalRoutePolicyV1::require(LocalV1)),
                provider: Some(ProviderRouteV1::new(
                    manifest(LocalV1, EgressDeclarationV1::AmbientNetwork),
                    operator(OPERATOR_A),
                )),
                ..fast()
            },
            Refusal::ProviderIncompatible,
        ),
        (
            "K9 only operator A is allowed",
            RouteInputsV1 {
                local: Some(
                    LocalRoutePolicyV1::require(FastV1).only_configuration(operator(OPERATOR_A)),
                ),
                provider: Some(provider(FastV1, OPERATOR_B)),
                ..fast()
            },
            Refusal::OperatorConflict,
        ),
        (
            "K10 local policy is missing",
            RouteInputsV1 {
                local: None,
                ..fast()
            },
            Refusal::NoLocalPolicy,
        ),
        (
            "time is unknown",
            RouteInputsV1 {
                now_unix_seconds: None,
                ..fast()
            },
            Refusal::TimeUnknown,
        ),
        (
            "time is a zero placeholder",
            RouteInputsV1 {
                now_unix_seconds: Some(0),
                ..fast()
            },
            Refusal::TimeUnknown,
        ),
    ];
    for (row, inputs, expected) in rows {
        assert_eq!(decide_route_v1(inputs).err(), Some(expected), "{row}");
    }
}

#[test]
fn an_operator_restriction_still_permits_that_operator() {
    let local = LocalRoutePolicyV1::require(FastV1).only_configuration(operator(OPERATOR_A));
    assert!(
        decide_route_v1(RouteInputsV1 {
            local: Some(local),
            ..fast()
        })
        .is_ok()
    );
}

/// Every combination of profile statements. A route is permitted only where all
/// of them agree on a profile that has a reviewed binder, so no source can add
/// a route that another source refused.
#[test]
fn only_full_agreement_on_a_supported_profile_is_permitted() {
    let restrictions = || std::iter::once(None).chain(PROFILES.map(Some));
    let mut permitted = Vec::new();
    let mut cases = 0;
    for local in PROFILES {
        for realm in restrictions() {
            for invitation in restrictions() {
                for offered in restrictions() {
                    cases += 1;
                    let outcome = decide_route_v1(RouteInputsV1 {
                        local: Some(LocalRoutePolicyV1::require(local)),
                        realm: realm.map_or(RealmRouteV1::NotRequired, RealmRouteV1::Requires),
                        invitation: invitation
                            .map_or(InvitationRouteV1::Silent, InvitationRouteV1::RestrictedTo),
                        provider: offered.map(|profile| provider(profile, OPERATOR_A)),
                        now_unix_seconds: Some(NOW),
                    });
                    let agreed = realm.is_none_or(|profile| profile == local)
                        && invitation.is_none_or(|profile| profile == local)
                        && offered == Some(local)
                        && matches!(local, LocalV1 | FastV1);
                    assert_eq!(
                        outcome.is_ok(),
                        agreed,
                        "{local:?} {realm:?} {invitation:?} {offered:?}"
                    );
                    if let Ok(permit) = outcome {
                        assert_eq!(permit.binding().profile(), local);
                        permitted.push(local);
                    }
                }
            }
        }
    }
    assert_eq!(cases, 5 * 6 * 6 * 6);
    // Silent or matching realm, times silent or matching invitation.
    assert_eq!(permitted.len(), 2 * 2 * 2);
}

#[test]
fn diagnostics_name_no_profile_provider_or_operator() {
    let refusals = [
        RouteRefusalV1::NoLocalPolicy,
        RouteRefusalV1::TimeUnknown,
        RouteRefusalV1::RealmUnverified,
        RouteRefusalV1::RealmConflict,
        RouteRefusalV1::InvitationConflict,
        RouteRefusalV1::OperatorConflict,
        RouteRefusalV1::ProviderIncompatible,
        RouteRefusalV1::NoRouteBinding,
        RouteRefusalV1::RouteChanged,
    ];
    let permit = decide_route_v1(fast()).expect("K1");
    let policy = LocalRoutePolicyV1::require(FastV1).only_configuration(operator(OPERATOR_A));
    let mut lines = vec![format!("{permit:?}"), format!("{policy:?}")];
    lines.extend(
        refusals
            .iter()
            .flat_map(|refusal| [format!("{refusal:?}"), refusal.to_string()]),
    );
    for line in lines {
        let line = line.to_lowercase();
        for private in [
            "fast",
            "session-chat",
            "synthetic",
            "161",
            "a1a1",
            "1700000000",
        ] {
            assert!(!line.contains(private), "{line}");
        }
    }
}

#[test]
fn a_retry_is_permitted_only_on_the_originally_bound_route() {
    use RouteRefusalV1 as Refusal;
    let first = decide_route_v1(fast()).expect("first attempt");
    let later = || RouteInputsV1 {
        now_unix_seconds: Some(NOW + 1),
        ..fast()
    };
    // The same second is not a regression.
    for inputs in [fast(), later()] {
        let retry = decide_retry_v1(Some(first.binding()), inputs).expect("same route");
        assert_eq!(retry.binding().profile(), FastV1);
        assert!(
            retry.binding().configuration_fingerprint()
                == first.binding().configuration_fingerprint()
        );
    }
    let cases = [
        (
            "policy tightened to private",
            RouteInputsV1 {
                local: private(),
                ..later()
            },
            Refusal::ProviderIncompatible,
        ),
        (
            "policy became unreadable",
            RouteInputsV1 {
                local: None,
                ..later()
            },
            Refusal::NoLocalPolicy,
        ),
        (
            "provider removed",
            RouteInputsV1 {
                provider: None,
                ..later()
            },
            Refusal::ProviderIncompatible,
        ),
        (
            "another operator, which current policy would accept first time",
            RouteInputsV1 {
                provider: Some(provider(FastV1, OPERATOR_B)),
                ..later()
            },
            Refusal::RouteChanged,
        ),
        (
            "another profile, which current policy would accept first time",
            RouteInputsV1 {
                local: Some(LocalRoutePolicyV1::require(LocalV1)),
                provider: Some(provider(LocalV1, OPERATOR_A)),
                ..later()
            },
            Refusal::RouteChanged,
        ),
        (
            "time is unknown",
            RouteInputsV1 {
                now_unix_seconds: None,
                ..later()
            },
            Refusal::TimeUnknown,
        ),
        (
            "time is earlier than the original selection",
            RouteInputsV1 {
                now_unix_seconds: Some(NOW - 1),
                ..later()
            },
            Refusal::TimeUnknown,
        ),
    ];
    for (case, inputs, expected) in cases {
        let refusal = decide_retry_v1(Some(first.binding()), inputs).err();
        assert_eq!(refusal, Some(expected), "{case}");
    }
    // A restart that kept no binding cannot tell which route it was using.
    assert_eq!(
        decide_retry_v1(None, later()).err(),
        Some(Refusal::NoRouteBinding)
    );
}
