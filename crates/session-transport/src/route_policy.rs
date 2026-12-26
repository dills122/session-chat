use std::fmt;

use thiserror::Error;

use crate::{
    AdapterManifestV1, BindingFingerprint, EnforcementModeV1, TransportBindingRecordV1,
    TransportProfileId, bind_fast_transport_v1, bind_transport_v1,
};

/// The one route this client's user or administrator allows.
///
/// It holds a single profile, so there is no list to fall back through. Nothing
/// received from a peer, provider or realm can construct or widen it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LocalRoutePolicyV1 {
    profile: TransportProfileId,
    configuration: Option<BindingFingerprint>,
}

impl LocalRoutePolicyV1 {
    #[must_use]
    pub const fn require(profile: TransportProfileId) -> Self {
        Self {
            profile,
            configuration: None,
        }
    }

    /// Also restricts the operators and settings covered by one configuration.
    #[must_use]
    pub const fn only_configuration(self, configuration: BindingFingerprint) -> Self {
        Self {
            configuration: Some(configuration),
            ..self
        }
    }
}

impl fmt::Debug for LocalRoutePolicyV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LocalRoutePolicyV1([redacted])")
    }
}

/// What local policy learned about a realm it already trusts independently.
///
/// This type carries a result. It does not verify a realm, and a realm named
/// only by an invitation must be reported as [`RealmRouteV1::Unverified`].
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum RealmRouteV1 {
    /// Local policy does not require a realm.
    NotRequired,
    /// A required realm is missing, stale, unreadable or a different realm.
    Unverified,
    /// The trusted realm permits only this profile.
    Requires(TransportProfileId),
}

/// An invitation's authenticated route statement. It can only narrow.
///
/// The v2 invitation carries no such field, so its callers use
/// [`InvitationRouteV1::Silent`].
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum InvitationRouteV1 {
    Silent,
    RestrictedTo(TransportProfileId),
}

/// One installed provider and the configuration it would run with.
#[derive(Clone)]
pub struct ProviderRouteV1 {
    manifest: AdapterManifestV1,
    configuration: BindingFingerprint,
}

impl ProviderRouteV1 {
    #[must_use]
    pub const fn new(manifest: AdapterManifestV1, configuration: BindingFingerprint) -> Self {
        Self {
            manifest,
            configuration,
        }
    }
}

/// A delivery component that can say which route it is set up to use.
///
/// Read the answer from the settings this instance acts on, such as the address
/// it will dial. Do not repeat what a caller described. `None` means unknown
/// and refuses. The answer is trusted, so a component that names one operator
/// and contacts another defeats the check.
pub trait ConfiguredRouteV1 {
    fn configured_route(&self) -> Option<ProviderRouteV1>;
}

/// Everything one client knows before it makes contact.
///
/// `None` means missing or unknown. Callers must not substitute a default
/// policy, zero or an earlier time.
#[derive(Clone)]
pub struct RouteInputsV1 {
    pub local: Option<LocalRoutePolicyV1>,
    pub realm: RealmRouteV1,
    pub invitation: InvitationRouteV1,
    pub provider: Option<ProviderRouteV1>,
    pub now_unix_seconds: Option<u64>,
}

/// Permission to start one endpoint on the bound route.
///
/// Only [`decide_route_v1`] creates it. It cannot be cloned and says
/// nothing about identity providers, admission or the peer's own policy.
pub struct RoutePermitV1 {
    binding: TransportBindingRecordV1,
}

impl RoutePermitV1 {
    #[must_use]
    pub const fn binding(&self) -> &TransportBindingRecordV1 {
        &self.binding
    }
}

impl fmt::Debug for RoutePermitV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RoutePermitV1([redacted])")
    }
}

/// Why this client refused. No variant carries a profile, operator or realm.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum RouteRefusalV1 {
    #[error("local route policy is missing")]
    NoLocalPolicy,
    #[error("current time is unknown")]
    TimeUnknown,
    #[error("required realm evidence is not established")]
    RealmUnverified,
    #[error("realm does not permit the required route")]
    RealmConflict,
    #[error("invitation does not permit the required route")]
    InvitationConflict,
    #[error("operator configuration is not permitted")]
    OperatorConflict,
    #[error("no compatible provider for the required route")]
    ProviderIncompatible,
    #[error("no valid route binding to retry")]
    NoRouteBinding,
    #[error("retry would change the bound route")]
    RouteChanged,
}

/// Decides whether this client may start an endpoint. Performs no I/O.
///
/// Every source must allow the route in local policy. A refusal is final for
/// these inputs and never names an alternative. Call it on each client,
/// before constructing an endpoint.
pub fn decide_route_v1(inputs: RouteInputsV1) -> Result<RoutePermitV1, RouteRefusalV1> {
    let local = inputs.local.ok_or(RouteRefusalV1::NoLocalPolicy)?;
    let now = inputs
        .now_unix_seconds
        .filter(|now| *now != 0)
        .ok_or(RouteRefusalV1::TimeUnknown)?;
    match inputs.realm {
        RealmRouteV1::NotRequired => {}
        RealmRouteV1::Unverified => return Err(RouteRefusalV1::RealmUnverified),
        RealmRouteV1::Requires(profile) if profile == local.profile => {}
        RealmRouteV1::Requires(_) => return Err(RouteRefusalV1::RealmConflict),
    }
    match inputs.invitation {
        InvitationRouteV1::Silent => {}
        InvitationRouteV1::RestrictedTo(profile) if profile == local.profile => {}
        InvitationRouteV1::RestrictedTo(_) => return Err(RouteRefusalV1::InvitationConflict),
    }
    let provider = inputs
        .provider
        .ok_or(RouteRefusalV1::ProviderIncompatible)?;
    if local
        .configuration
        .is_some_and(|allowed| allowed != provider.configuration)
    {
        return Err(RouteRefusalV1::OperatorConflict);
    }
    let configuration = *provider.configuration.as_bytes();
    // Profiles without a reviewed binder have no route, whatever is installed.
    let binding = match local.profile {
        TransportProfileId::LocalV1 => bind_transport_v1(
            local.profile,
            provider.manifest,
            configuration,
            EnforcementModeV1::InProcessNoNetwork,
            now,
        ),
        TransportProfileId::FastV1 => bind_fast_transport_v1(provider.manifest, configuration, now),
        TransportProfileId::PrivateInteractiveV1
        | TransportProfileId::PrivateMixnetV1
        | TransportProfileId::OffGridV1 => return Err(RouteRefusalV1::ProviderIncompatible),
    }
    .map_err(|_| RouteRefusalV1::ProviderIncompatible)?;
    Ok(RoutePermitV1 { binding })
}

/// Decides whether one more attempt may use the originally bound route.
///
/// Supply current inputs, not the ones used before. An adapter's retry advice,
/// a durable outbox item or an earlier permit is not permission. A different
/// profile, operator configuration, adapter or enforcement refuses even if
/// current policy would accept it for a fresh session.
///
/// A refusal says nothing about earlier attempts, which may already have
/// exposed this client. Attempt counts and expiry stay with the work's owner.
pub fn decide_retry_v1(
    bound: Option<&TransportBindingRecordV1>,
    current: RouteInputsV1,
) -> Result<RoutePermitV1, RouteRefusalV1> {
    let bound = bound.ok_or(RouteRefusalV1::NoRouteBinding)?;
    let permit = decide_route_v1(current)?;
    let route = &permit.binding;
    if route.selected_at_unix_seconds() < bound.selected_at_unix_seconds() {
        return Err(RouteRefusalV1::TimeUnknown);
    }
    if route.profile() != bound.profile()
        || route.adapter_id() != bound.adapter_id()
        || route.adapter_version() != bound.adapter_version()
        || route.configuration_fingerprint() != bound.configuration_fingerprint()
        || route.enforcement() != bound.enforcement()
    {
        return Err(RouteRefusalV1::RouteChanged);
    }
    Ok(permit)
}
