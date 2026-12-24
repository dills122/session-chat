# ADR 0001: Separate session security, admission, rendezvous, and transport

Status: accepted for the v2 design baseline

Date: 2026-08-16

## Context

Coupling GitHub, portable credential or secret capability admission to fast P2P
or mixnet delivery would fragment protocols and complicate security analysis.

## Decision

Keep four independent layers.

1. MLS session security and membership
2. Admission evidence and policy verifying proposed session member key bindings
3. Encrypted pre-membership rendezvous and offline mailboxes
4. Transport of opaque encrypted envelopes without provider-specific fields

Publish invitations out of band.

## Consequences

Require explicit interfaces that keep provider data out of transport objects.
GitHub and anonymous admission share one session protocol. Fast and Private
share one envelope format. Test substitution across at least two admission
methods and two transports to support combinations like GitHub Private
without forks.
