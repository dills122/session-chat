# Security Hardening Proposal: Make a realm replaceable without making it trusted for content

## Decision

How can individuals or small organizations replace a failed realm host
without granting it content, membership or universal key authority?

## Executive Recommendation

Target **Option 2, Signed portable realm appliance**. Build **Option 1,
Hostname-preserving Compose appliance** first. Defer **Option 3, Split-operator
realm** until single-node measurements justify expansion. Replacement relies
on portable images and signed authority. Expect downtime and possible opaque
mail loss. Clients retain MLS state and peers authorize transport rotation.

## Evidence

The review compared realm, transport, mailbox authority, rollback and
deployment contracts with primary operational documentation.

| Evidence | Finding or document | What it establishes |
| --- | --- | --- |
| `H001` | [Realm administration and infrastructure boundaries](../../../ARCHITECTURE_V2.md) | Realms configure services and may observe operational metadata, but should not possess message keys or plaintext. |
| `H002` | [Transport contracts](../../../TRANSPORTS.md) | Delivery moves opaque envelopes, rights are separate, and Private mode cannot silently downgrade. |
| `H003` | [Right-specific capability decision](../../../adr/0010-use-right-specific-mailbox-capabilities.md) | Deposit, receive, acknowledgement, and rotation authority cannot be collapsed into an ambient host credential. |
| `H004` | [Phase 3 deployment gates](../../../ROADMAP_V2.md) | Compose packaging must also prove durable CAS, rollback rejection, crash recovery, concurrency, and bounded abuse. |
| `H005` | [Docker Compose production guidance](https://docs.docker.com/compose/how-tos/production/) | A single-server Compose deployment is an officially supported simple production shape, with production overrides and restart policy. |
| `H006` | [Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/) | Per-service file mounts narrow secret exposure compared with ambient environment variables, but remain host-managed files. |
| `H007` | [OCI image specification](https://github.com/opencontainers/image-spec/blob/main/spec.md) | Content-addressed, interoperable images support portable packaging and digest pinning across runtimes. |
| `H008` | [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https) | A domain with reachable ports can automate certificate issuance, renewal, and HTTPS redirection. |
| `H009` | [RFC 8615 well-known URIs](https://www.rfc-editor.org/info/rfc8615) | A stable HTTPS location can publish realm metadata, but origin control means discovery is not an independent trust anchor. |
| `H010` | [PostgreSQL backup and restore](https://www.postgresql.org/docs/current/backup.html) | Portable and continuous backup mechanisms exist, but operators must choose and test recovery assumptions. |

## Current Design And Failure Mode

At review, Compose services were planned. First contact already separated
directory and sealed mailbox and required monotonic receive-bundle generations.
Discovery, root custody, service-key rotation, migration and restore remained
open.

Inference from H001–H010: concentrating all roles, volumes, keys and TLS
on one host makes DNS, TLS accounts and backups the effective identity.
An operator faces untested restores or apparent impersonation after loss.
Compromise of a routine online root grants continuity authority. Premature
federation or Kubernetes expands trust before even one bounded service exists.

## Desired Invariants

1. Host, proxy, database, backups and admins receive no MLS secrets, device
   roots, message plaintext, raw provider tokens or canonical plaintext roster.
2. Clients pin stable identity. Endpoint/service-key changes require a
   versioned descriptor, strictly increasing generation and continuity signature.
3. DNS, Web PKI and `/.well-known/` locate services without replacing pins.
4. Offline root signs configuration generations and service delegations.
   Only role keys go online for routine traffic.
5. Realms cannot add members, approve for inviters or rotate participant
   receive/acknowledgement authority.
6. Active endpoint changes require member/session authentication regardless
   of realm redirects.
7. Replacement uses pinned OCI images and declarative configuration without
   source builds or cloud lock-in.
8. Restore must preserve monotonic generations, idempotency and capability
   boundaries. Otherwise require explicit trust in a new realm.
9. Back up only server configuration, public data, operational metadata and
   opaque encrypted objects. Exclude client plaintext and group keys.
10. Disclose availability limits, undelivered mail loss and possible expired
    invitation reissue.
11. Private migration to ordinary HTTPS or fast relay requires explicit
    profile change.

## Constraints And Non-Goals

Phase 1 stays headless, in-memory and deployment-independent. Start on one
Linux Compose host without requiring managed databases, Kubernetes or
federation. Withhold anonymity, high availability and traffic-analysis claims.
A realm root has no global CA or account recovery role. Missing opaque mail
or capability state requires restore or client republication.

## Before Architecture

[Diagram source](../diagrams/portable-realm-hosting-before.mmd)

```mermaid
flowchart LR
  C["Client"] -->|"hostname and TLS"| H["Single realm host"]
  H --> D["Directory and opaque mailbox state"]
  H --> K["Online service keys"]
  F["Host failure"] --> H
  B["Ad hoc backup"] -.-> D
```

The diagram models future concentration risk.

## Options

### Option 1: Hostname-preserving Compose appliance

Package bounded Phase 3 services in a versioned Compose profile. Use the
controls below with supported PostgreSQL, automatic HTTPS renewal and restart
policies. Provide versioned backup/restore, upgrade and smoke commands.
Ordinary Linux replacement requires retained hostname, DNS access, realm and
service secrets and fresh backup. Hostile DNS/TLS replacement, offline root
custody and identity migration remain unsolved.

[After-diagram source](../diagrams/portable-realm-hosting-compose-after.mmd)

```mermaid
flowchart LR
  C["Client"] --> TLS["Automatic HTTPS"] --> A["Compose realm"]
  I["Pinned OCI images"] --> A
  S["Per-service secrets"] --> A
  A --> DB["PostgreSQL"]
  B["Encrypted tested backup"] --> DB
```

Budget for image publication and updates. TLS automation reduces expiry
errors but depends on DNS and ACME. Mounted role files limit accidental
cross-service access while remaining admin-controlled. Restore earlier image
digests only with compatible schema. Forbid destructive downgrade.

### Option 2: Signed portable realm appliance

Extend Option 1 with canonical `RealmDescriptorV1` containing random realm ID,
protocol version, monotonic generation, validity interval, enabled profiles
and limits, per-role endpoints and verification keys, prior-descriptor digest
and offline-root signature. Pin ID and root fingerprint on explicit first
trust or authenticated invitation. Validate signature, pin, time, generation
and chain before using even the latest `/.well-known/session-chat` descriptor.

Bounded online delegations let directory and mailbox sign routine responses
without future migration power. Existing members rotate deposit endpoints via
MLS-authenticated application messages or equivalent transitions. Expire and
reissue outstanding invitations when unreachable or unsafe to migrate.

[After-diagram source](../diagrams/portable-realm-hosting-signed-descriptor-after.mmd)

```mermaid
flowchart LR
  R["Offline realm root"] -->|"sign generation"| D["Pinned realm descriptor"]
  C["Client"] -->|"verify chain"| D
  D --> OLD["Old appliance"]
  D --> NEW["Replacement appliance"]
  P["MLS-authenticated peer update"] -->|"rotate session endpoint"| C
  DNS["DNS / well-known"] -.->|"location only"| D
```

Client state enables rollback detection. DNS or certificate takeover alone
cannot replace pins. Budget for custody UX, caching, rotation, key issuance
and revocation, client protocol and offline peers. One realm suffices without
federation. Roll back to compatible endpoints only via a higher generation.

### Option 3: Split-operator realm

Separate address directory, sealed invitation mailbox, rendezvous/mailbox
and transport across independent administrative or network failure domains.
Verify delegated keys per role and use privacy-partitioned lookup or mixnet
as required. Independent roots can limit compromise but complicate bootstrap
and rotation. Three VMs under one organization cannot establish non-collusion.

[After-diagram source](../diagrams/portable-realm-hosting-split-after.mmd)

```mermaid
flowchart LR
  C["Client"] --> D["Directory operator"]
  C --> M["Mailbox operator"]
  C --> R["Relay or mix operator"]
  K["Pinned role roots"] --> D
  K --> M
  K --> R
```

Reuse Option 2 images and APIs. Change operator and endpoint placement.
Returning to co-location requires explicit privacy-profile selection.
Private never fails over automatically.

## Comparison

| Dimension | Compose | Signed portable | Split operator |
| --- | --- | --- | --- |
| Security | Concentrated metadata and keys | Pinned continuity and peer-controlled migration | Partitions views and compromise under non-collusion |
| Performance | Fewest hops | Cached verification, unchanged data path | Added network and privacy latency |
| Memory | Shared host | Adds descriptor/key history | Repeated overhead |
| Reliability | One failure domain | Overlap and disaster modes, rejects stale state | Role isolation but more dependencies |
| Operations | Backup and upgrades | Root custody, generations, drain, drills | Coordinate incidents, certificates, monitoring, clocks, versions and abuse |
| Migration | Retain hostname and keys | Signed changes or explicit new realm | Topology and policy changes |

Publish CPU, memory, disk, restore time and failure measurements before
claims about ease or availability.

## Recommendation

Prove one-command Option 1 and restore first. Reserve standalone Option 1 for
local labs where clients reset with hosts. Require Option 2 before hosted
reliance. Consider Option 3 only with independent operators, sufficient
traffic and a named metadata adversary.

## Evidence Coverage And Residual Risk

| Evidence | Option 1 | Option 2 | Option 3 | Residual risk |
| --- | --- | --- | --- | --- |
| `H001` — realm boundary | Mitigates through opaque services | Addresses with explicit root/service roles | Further partitions operators | Host still controls availability and sees role metadata |
| `H002`–`H003` — transport rights | Preserves if services implement typed caps | Addresses migration without realm super-capability | Preserves across operators | Stolen client capabilities remain bearer authority |
| `H004` — Phase 3 durability gates | Requires them | Requires them plus descriptor monotonicity | Requires them independently per role | No service implementation or crash evidence exists yet |
| `H005`–`H008` — portable packaging/TLS | Addresses baseline | Inherits | Inherits per operator | Supply-chain compromise or malicious images can violate all guarantees |
| `H009` — discovery | Uses origin as location | Separates location from pinned identity | Separates per role | First-use trust and invitation bootstrap remain human/policy decisions |
| `H010` — backup/restore | Mitigates host loss | Adds classified continuity behavior | Adds per-role restores | Backups preserve metadata and opaque ciphertext beyond live TTL unless pruned |

## Migration And Rollout

Start `local` Compose with test keys and deterministic smoke data.
Require resource bounds and redaction tests before a production-shaped
profile. Publish multi-architecture OCI images by immutable digest. Preserve
optional source-build instructions for reproducibility.

Bootstrap role secrets and offline root locally. Mount only service-specific
online secrets. Never send secrets to project services or put secret files in
commits, images or ordinary environment variables. Print fingerprint for
out-of-band verification. Keep encrypted root recovery package off-host.

- **Planned** — Verify backup freshness, start replacement, restore, check
  conformance, sign a higher-generation overlap descriptor, monitor bounded
  old-work drain and retire old service.
- **Sudden loss** — Restore latest root bundle and database backup with
  bounded mail loss or require explicit trust in a new realm. Reject snapshots
  behind descriptor or client cache.

## Validation Plan

- On a clean supported Linux VM with only Docker/Compose installed, measure the
  time and operator actions from configuration to healthy HTTPS service. Record
  every prerequisite; “one command” begins after DNS and firewall setup.
- Verify images are referenced by digest, run as non-root where practical, use
  read-only filesystems and explicit writable volumes, have health checks and
  resource limits, and receive only their role-specific secrets.
- Capture traffic and inspect database, volumes, backups, logs, metrics, crash
  output, and proxy access logs using plaintext and secret canaries. Any client
  group key or plaintext is a stop condition.
- Flood every unauthenticated endpoint at maximum valid size and malformed size;
  verify bounded CPU, memory, storage, retries, and stable rejection behavior.
- Crash before and after directory generation CAS, mailbox acknowledgement,
  idempotency recording, and outbox writes. Competing service instances must not
  accept two successor generations.
- Perform monthly-style restore drills onto a different Linux distribution or
  OCI runtime host. Measure recovery time and point objective, retained data,
  expired-data pruning, and stale-snapshot behavior.
- Test planned migration with old/new overlap, clients offline for the entire
  overlap, a malicious lower-generation descriptor, DNS takeover, TLS
  reissuance, missing old root, and compromised online service keys.
- Assert that realm-signed endpoint changes do not provide receive,
  acknowledgement, rotation, admission, or MLS membership authority.
- Run Private-mode network-deny tests during host failure; no direct or fast
  endpoint may be contacted automatically.

## Implementation Work Packages

- Define the minimum service graph, data classification, and Compose threat
  model before writing deployment files.
- Implement service health/readiness and conformance endpoints with no secret
  or stable-participant output.
- Produce digest-pinned OCI images and a single-node Compose profile with Caddy,
  PostgreSQL, quotas, secrets, and production-safe defaults.
- Implement backup, restore, upgrade, rollback, and clean-host smoke scripts.
- Specify canonical `RealmDescriptorV1`, offline-root delegation, generation,
  expiry, prior-digest chaining, and client cache rules; record it in an ADR.
- Implement planned and disaster migration simulators before exposing network
  services to users.
- Add MLS-authenticated participant endpoint rotation without granting the realm
  a right-specific capability it does not own.
- Add the optional split-operator profile only after the observer matrix and
  non-collusion claims are testable.

## Open Questions

- How should first-use trust convey deployment, organization or privacy-domain
  root scope without implying global identity?
- Which directory generations, mail, dedupe records and online keys require
  restore, allow discard or forbid backup?
- How long can overlap avoid excess correlation or stolen-capability lifetime?
- Should offline-root rotation use cross-signatures, threshold recovery or
  explicit client trust reset?
- Which PostgreSQL major and backup mechanism fit measured writes and recovery?
- Is domain-free NAT operation useful? How should weaker local trust and
  discovery be labeled?
- What operator independence and traffic justify split-profile metadata claims?
