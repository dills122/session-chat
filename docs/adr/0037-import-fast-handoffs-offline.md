# ADR 0037: Import Fast handoffs offline

Status: accepted for the terminal laboratory

Date: 2026-12-12

## Context

The two-computer trial needed a separate copy step on macOS because the
joining process could not read Downloads. On Windows, attachments commonly
inherit directory permissions. The adapter joiner checks the protected
descriptor in [ADR 0035](0035-bind-local-artifacts-to-created-filesystem-objects.md).
The scripted membership joiner previously checked file shape without enforcing
that same Windows policy.

## Decision

Give each terminal command an explicit offline import. The operator chooses
one source file and one new destination under a trusted local directory.
Import can read a regular file with inherited permissions. It never searches
Downloads, changes the source permissions, replaces a file, or starts Iroh.

- `sessionctl-net` verifies the canonical signed v2 invitation and its time
  interval against the existing scripted clock.
- `sessionctl-fast-adapter` decodes the v2 test mailbox authority against the
  requested path policy and the live clock. The bundle contains all three
  mailbox rights. It cannot grant MLS admission.

Both use bounded reads and validate the same bytes they publish. Publish
through a new owner-only temporary file and a non-replacing hard link with
an identity check. Apply the same publication rule to the scripted host's
invitation and the joiner's internal copy. Both joiners validate their input
again and enforce the ADR 0035 protected DACL on Windows. The CLI reports
coarse import results without paths, endpoints or bearer bytes.

## Consequences

The operator must use a local filesystem supporting hard links and choose a
new destination for each import. The original, imported copy and messenger
attachment remain the operator's cleanup responsibility. Prior exposure of
a source cannot be undone. An authenticated, confidential transfer remains
essential because someone could substitute a different valid object.

The invitation clock cannot distinguish two runs with the same scripted
timestamps. Freshness depends on the current host's invitation and live
connection window. Import neither extends that window nor consumes an
invitation. Wire formats, approval and transport authority remain unchanged.
