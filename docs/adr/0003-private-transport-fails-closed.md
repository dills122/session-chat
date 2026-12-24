# ADR 0003: Private transport fails closed

Status: accepted for the v2 design baseline

Date: 2026-08-16

## Context

Automatic fallback during mixnet disruption could expose IPs or relationships
through direct or ordinary relay connections.

## Decision

Private delivery failure makes the session unavailable. Never silently switch to
direct P2P, fast relay or out-of-profile identity/content paths. Changing
guarantees requires explicit user review and creation of or migration to a
differently named profile.

## Consequences

Accept lower availability. UI must report failure without encouraging hidden
downgrade. Require network-isolation and packet-capture tests before release.
Evaluate updates, telemetry, crash reports, avatars, previews and identity
traffic within the profile.
