# Secure development and merge gates

Repository policy for the Rust laboratory, terminal experiments and site

The [CI workflow](../.github/workflows/ci.yml) covers code and documentation.
Passing CI cannot establish production readiness.

## Required `CI / Gate`

| Job | Enforced evidence |
| --- | --- |
| Rust | Pinned toolchain, locked graph, Clippy and tests on Linux and Windows, plus macOS outside PRs. Linux also checks formatting and warning-free rustdoc. |
| L2 evidence | Linux and Windows recovery and candidate checks. Non-PR runs add macOS, the full I/O matrix and attestation. Verify provenance separately (ADRs 0028/0030). |
| Retained Node tools | Pinned Node, coverage policy, setup and sealed-provider tests |
| Astro project site | Locked install, type check, static build and generated copy comparison |
| Rust production coverage | Pinned source-based driver; integration-target production measurement; 92.23% workspace lines, 88.00% regions, 85.64% functions, and 90% lines for every vital library component |
| Repository policy | Checker and L2 candidate tests, local Markdown links, JSON parsing, evidence-manifest references/digests, absence of developer-local paths/placeholders, and immutable action references |
| Rust dependency policy | RustSec advisories/yanks, reviewed license allowlist and exact-crate exceptions, supported application target graph, crates.io-only sources, and no wildcard requirements |
| Pull-request dependency review | Rejects newly introduced moderate-or-higher vulnerabilities in runtime or unknown scopes, with [one exception](#pull-request-advisory-exception) |
| Gate | Uses `always()` and verifies every intended job result, including an intentional dependency-review skip outside pull requests |

The exact reviewed non-instrumented source allowance set is canonical in
[CODE_COVERAGE.md](CODE_COVERAGE.md#approved-non-instrumented-source-allowances).
Repository tests bind that list and this threshold tuple to `COVERAGE_POLICY`;
additions require a reviewed policy and documentation change.

Every PR triggers the same required check, including docs-only changes.
While hosted macOS runners are unreliable, macOS PR checks
run the same Rust and L2 steps separately. Review failures, but a queued,
cancelled or failed Mac job cannot block a merge. Pushes to `master`, nightly
and manual CI runs still require all three platforms. When capacity stabilizes,
remove both PR exclusions from the CI matrices and remove the two advisory jobs.

Jobs have timeouts. Checkout drops credentials and default permissions are
read-only. L2 declares OIDC and attestation write permissions. Its signing
step runs only outside PRs. The advisory jobs have read-only access.
Pin remote actions (including those in local composite actions) and reusable workflows to full
commits and Docker actions to SHA-256 digests. The checker walks decoded
YAML keys, including flow and quoted forms (ADR 0028). It rejects aliases,
tags, complex keys, expressions and multiline action references.

The Rust matrix caches dependency builds by OS, toolchain and locked graph.
Exclude workspace crates, credentials and installed binaries. Compile on cache
miss. Any required platform failure fails the aggregate gate.

Evidence manifests use an explicit dependency-free line grammar: blank lines,
`#` comments, credential-free `https://` sources, or canonical forward-slash
repository file paths beneath `apps/`, `crates/`, `docs/`, `scripts/`, or
`spikes/`. The checker rejects dot segments, backslashes, absolute paths,
colons/NTFS alternate streams, unknown lines, symlink components, missing
targets, directories, and targets outside the selected evidence root.
Repository content remains bound by the
recorded Git revision; a sibling hardening record's collection digest binds the
exact inventory text, not mutable external page content.

Run these local checks. Hosted L2, platform matrices and PR dependency
review require CI.

```sh
cargo fetch --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings --no-deps
cargo test --workspace --all-features --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked --offline
node --test scripts/check-rust-coverage.test.mjs scripts/setup-codex-links.test.mjs spikes/sealed-invitation-provider/test/provider.test.mjs
node scripts/check-rust-coverage.mjs
node --test scripts/check-repository.test.mjs scripts/l2-candidate.test.mjs scripts/package-terminal.test.mjs
npm ci --prefix site
npm run check --prefix site
npm run build --prefix site
npm run dump:copy --prefix site
git diff --exit-code -- site/CONTENT_DUMP.md
node scripts/check-repository.mjs
cargo deny --all-features --locked check
git diff --check
```

`cargo deny` requires the separately installed, reviewed tool. CI runs the
pinned cargo-deny action. Advisory retrieval and GitHub dependency review
require network access; the compilation and test phases fetch once and then run
offline.

## Public site publication boundary

The Pages workflow publishes `master` only. Manual dispatch cannot change that:
both jobs skip unless `github.ref` is `refs/heads/master`, and checkout pins
`refs/heads/master` rather than the dispatched ref. Pages and OIDC write
permissions belong to the deploy job alone; the build job, which executes
untrusted third-party npm code through `npm ci` and the Astro action, holds
`contents: read` and cannot reach the Pages API or mint an id-token.

Publication is not yet gated on a successful CI result for the exact deployed
SHA. The Pages push trigger fires alongside CI for the same commit, so an
in-workflow check of that commit's `Gate` result would race its own CI run; a
`workflow_run` redesign is the correct fix and is not in this boundary yet.
Environment branch restrictions and deployment reviewers on `github-pages`
remain external repository settings.

## Dependency monitoring

Dependabot monitors Cargo, GitHub Actions and the site npm graph. Confirm
alert and update settings separately. Cargo deny runs on pull requests,
master pushes and scheduled checks. Dependency review compares PR base and head.

## Release arithmetic

The root and SQLCipher spike enable release overflow checks to catch wrapped
lengths, counters and epochs. The separate [Terminal builds workflow](../.github/workflows/terminal-builds.yml)
builds chat and Fast adapter in release mode, smoke tests offline and records
SHA-256. [Terminal releases](ROADMAP_V2.md#terminal-and-release-status)
provide unsigned test archives. Checksums alone cannot authenticate a publisher.

When a test build ships, verify the tag, CI run, package revision and checksums.
Update [release status](ROADMAP_V2.md#terminal-and-release-status), download
links in the [README](../Readme.md), [docs index](README.md), [Chat](../apps/sessionctl/TERMINAL_BUILD.md) and
[Fast](../apps/sessionctl/FAST_HANDOFF.md) guides and [site](../Readme.md#project-site).
Keep live results tied to the tested revision.

## GitHub settings that complete the gate

Repository configuration must require the unique `CI / Gate` status on an
up-to-date branch. GitHub Actions should default to read-only tokens, must not
approve pull requests, and should require full-commit action references.
Secret scanning, push protection, Dependabot alerts and security updates,
private vulnerability reporting, and CodeQL default setup should be enabled.

One non-author approval, stale-approval dismissal, approval after the latest
reviewable push, and conversation resolution are intended for security or
protocol changes. Until a genuine second reviewer exists, the repository must
record independent review as a production-release blocker rather than pretend a
sole author provides it.

Repository settings are external state. CI files do not prove they are enabled;
capture the settings through GitHub when preparing an audit or release.

<a id="deliberately-deferred-gates"></a>

## Additional gates

- Fuzzing, model/property tests, crash injection, Miri, and sanitizers become
  required when their parser, persistence, FFI, or state-machine surfaces land.
  See the [generated testing guide](GENERATED_TESTING.md) for current
  model and corpus coverage, replay instructions and gaps in automation.
- Platform-native macOS, Windows, and Linux behavior tests begin with their
  adapters. The shared workspace checks run on all three platforms.
- Image scanning begins with deployable OCI images.
- Runnable test archives now exist. Track SBOMs, binary attestations, signed
  reproducible updates and protected release environments as open work.
  L2 attestations cover evidence only.
- Coverage is a required regression gate under [the coverage policy](CODE_COVERAGE.md),
  but percentages are not a substitute for explicit security invariants and
  negative tests.

No dependency or cryptographic update is auto-merged. Advisory exceptions need
an affected-path analysis, owner, expiry or removal condition, and review.
License exceptions must be exact-crate scoped and justified in the selecting
ADR; unsupported target-only dependencies are excluded through the explicit
three-platform graph rather than silently licensed repository-wide.

### Pull-request advisory exception

Pull-request dependency review allows one advisory,
[GHSA-c38w-74pg-36hr](https://github.com/advisories/GHSA-c38w-74pg-36hr)
(CVE-2023-49092, moderate): `rsa` before 0.10.0 can leak a private key through
timing.

- **Where it is:** `rsa` 0.9.10, only in the lockfile of the throwaway
  [mailbox test](../spikes/private-mailbox-test/README.md). `arti-client` 0.49.0
  brings it in through `tor-llcrypto` and `ssh-key-fork-arti`.
- **Affected path:** the weakness needs an RSA private key in use. In the Arti
  0.49.0 source, RSA private keys appear in code for relays, directory
  authorities and stored keys. The test runs only a Tor client and gives it no
  RSA key. This comes from reading the source, not from a timing test.
- **Why not upgrade:** `rsa` 0.10.0 has the fix, but Arti 0.49.0 requires 0.9.
- **What it exposes:** the action cannot limit an exception to one folder, so
  this check no longer reports this advisory anywhere in the repository.
  `deny.toml` has no exception for it, so cargo-deny still rejects it in the
  main workspace.
- **Owner:** @dills122, who approved it on 2026-12-28.
- **Remove it** when Arti uses `rsa` 0.10 or the mailbox test is deleted, and
  review it by 2027-03-12. It does not cover using Arti in the main
  application. That needs its own analysis.

The [real-world E2E security test strategy](plans/REAL_WORLD_E2E_TESTING.md)
defines when deterministic two-client scenarios enter this required gate and
when heavier process, storage, network, packet-capture, platform, and release
lanes become mandatory. Those future lanes supplement this gate; they never
replace its always-on contract, unit, documentation, and dependency checks.
