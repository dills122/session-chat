# Session Chat

[![CI](https://github.com/dills122/session-chat/actions/workflows/ci.yml/badge.svg)](https://github.com/dills122/session-chat/actions/workflows/ci.yml)

Session Chat is building an open platform for temporary, end-to-end encrypted
conversations between two people. The goal is for independent clients to
work together and for people to choose who runs each delivery service.
The [terminal client](apps/sessionctl/README.md#interactive-terminal-chat)
is an experiment. Use synthetic data only.

**Current work** starts with [29 first-contact scenarios](docs/plans/FIRST_CONTACT_GAP_REVIEW.md).
We’re testing who can join, what each party can verify, and how clients
handle interruptions before investing in another interface. See the
[engineering queue](docs/ROADMAP_V2.md#build-queue) for the order of work.

## Two-computer test

[RC9 passed six standard runs and two extra conversations](docs/evidence/rc9-mac-droplet.md)
with Mac and Linux each hosting. Windows and human approval checks remain separate.

[Download RC9](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.9) on both computers.
Choose Windows x64, macOS arm64 or Linux x64. These are unsigned experiments.
Verify the builds, use test data only and share fresh handoffs through an
authenticated confidential channel. Online runs use public Iroh N0 services.

- **Talk to someone** with [sessionctl-chat](apps/sessionctl/TERMINAL_BUILD.md).
  Choose **H** to host. While waiting, use `/invite` to see the path and time
  left or `/new` to replace the invitation. Share only the current file privately.
  The guest chooses **J** and enters the path. For direct opening, run
  `sessionctl-chat open <file>` and type `/join`. Use `/verify` to see the code
  again. Compare over a separate trusted channel before `/approve`.
- **Test delivery** with [sessionctl-fast-adapter](apps/sessionctl/FAST_HANDOFF.md).
  Run loopback first. The separate mailbox authority file grants test access.

The two `.v2` files are incompatible. Never post either publicly.
The **Terminal builds** workflow also retains artifacts for 14 days on
relevant master pushes and manual runs, and checks packaging changes on PRs.

## Current implementation

Keep the invitation private. Anyone who obtains the secret can request
access. The comparison helps match a pending request to the intended
guest’s device. Only the MLS group transition grants membership.

- [Phase 1](docs/evidence/phase1-closeout.md) passed on Linux, macOS and
  Windows. Headless runs simulate approval. The SQLCipher laboratory recovers
  authorization, replay, MLS state and the Welcome outbox. Platform key
  protection, rollback resistance and power-loss durability remain open.
- The [scripted internet exchange](docs/evidence/sessionctl-net-2026-12-12.md)
  passed with each of Windows and macOS hosting on December 12, 2026.
  The Mac ran later code than [alpha.2](docs/releases/v0.1.0-alpha.2.md).
  The [RC3 chat](docs/evidence/sessionctl-chat-rc3.md) and
  [Fast adapter](docs/evidence/transport-iroh-fast.md) have separate evidence.
- See the [audit brief](docs/INDEPENDENT_AUDIT_BRIEF.md) for crate boundaries
  and the [source and release status](docs/ROADMAP_V2.md#terminal-and-release-status)
  for the experimental terminal controls.

## Local checks

The independent-process evidence runner requires a clean Git checkout.
Run it against the exact committed revision you want to assess.

```sh
cargo fetch --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --all-features --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline
cargo deny --all-features --locked check
cargo run -p sessionctl --locked --offline
cargo run -p sessionctl --bin sessionctl-l1 --locked --offline
```

The retained JavaScript research and repository tooling have no third-party
runtime dependencies:

```sh
node --test scripts/check-repository.test.mjs scripts/setup-codex-links.test.mjs
node --test spikes/sealed-invitation-provider/test/provider.test.mjs
node scripts/check-repository.mjs
```

## Project site

The Astro project under [`site/`](site/) presents the product thesis, protocol
flow, security claim ledger, current implementation, and roadmap. GitHub Pages
publishes it at [dills122.github.io/session-chat](https://dills122.github.io/session-chat/).

```sh
cd site
npm ci
npm run check
npm run build
npm run dump:copy
npm run dev
```

`npm run dump:copy` regenerates `site/CONTENT_DUMP.md` from the production
build so reviewers can assess every route without the visual layout. CI rejects
copy changes that leave this generated review artifact stale.

The site must preserve the same implemented, accepted-but-unimplemented,
proposed, deferred, and out-of-scope claim boundaries as the canonical v2
documents. The Pages workflow builds only static output from `master`.

## Repository map

- `apps/` contains terminal, headless and conformance clients.
- `crates/` contains retained Rust protocol code.
- `docs/` contains the product definition, architecture, threat model, roadmap,
  research, ADRs, and legacy evidence.
- `spikes/` contains disposable feasibility experiments; production crates must
  not depend on them.
- `scripts/` contains tested repository setup tooling.
- `site/` contains the static Astro project and its portable design tokens.

Start with [the v2 document index](docs/README.md). Security claims are bounded
by the evidence recorded there and in the tests. The
[secure-development policy](docs/SECURE_DEVELOPMENT.md) explains the required
merge gate and the repository settings that must back it.

## Legacy v1

The retired Angular/NestJS prototype is preserved by the `legacy-v1` tag rather
than duplicated in the active source tree. See the
[legacy archive index](docs/legacy-v1/README.md) for recovery commands, behavior,
and security lessons.

## License

[MIT](LICENSE)
