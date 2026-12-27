const envelope = 'crates/session-protocol/src/lib.rs';

export const targets = {
  signed_invitation_v2: {
    crate: 'session-protocol', test: 'invitation_decoder', limit: 513, baseline: 1,
    paths: ['crates/session-protocol/src/invitation.rs', 'crates/session-protocol/tests/support/hex.rs',
      'crates/session-protocol/tests/fixtures/signed-invitation-v1.hex',
      'crates/session-protocol/tests/fixtures/signed-invitation-v2.hex'],
  },
  envelope_encoding: {
    crate: 'session-protocol', test: 'envelope_encoding', limit: 64, baseline: 15,
    paths: [envelope],
  },
  inbox_history: {
    crate: 'session-storage', test: 'inbox_history', limit: 32, baseline: 8,
    paths: [envelope, 'crates/session-storage/src/lib.rs'],
  },
  join_history: {
    crate: 'session-inviter-transaction', test: 'join_history', limit: 32, baseline: 18,
    feature: 'join-history',
    paths: ['crates/session-inviter-transaction/src/lib.rs', 'crates/session-inviter-transaction/Cargo.toml'],
  },
  join_wire: {
    crate: 'session-protocol', test: 'join_wire', limit: 64, baseline: 53,
    paths: ['crates/session-protocol/src/protected_join.rs'],
  },
  admission_history: {
    crate: 'admission-capability', test: 'admission_history', limit: 32, baseline: 70,
    feature: 'admission-history',
    paths: ['crates/admission-capability/Cargo.toml', 'crates/admission-capability/src/lib.rs',
      'crates/admission-capability/tests/support/admission_history/host.rs',
      'crates/admission-capability/tests/support/admission_history/model.rs',
      'crates/session-admission/src/lib.rs', 'crates/session-core/src/lib.rs',
      'crates/session-crypto-hpke/src/lib.rs', 'crates/session-crypto-mls/src/lib.rs'],
  },
  local_stream: {
    // Selector, then at most one byte beyond the 24 KiB inner request bound.
    crate: 'session-protocol', test: 'local_stream', limit: 24578, baseline: 14,
    paths: [envelope, 'crates/session-protocol/src/local_stream.rs',
      'crates/session-protocol/src/invitation.rs', 'crates/session-protocol/src/protected_join.rs'],
  },
};

// Stable replay counts accepted vectors for invitations and distinct
// width pairs, model observations or checked rules for generated scenarios.
// A control started from nothing need not reach the baseline, but a scenario
// that observed nothing at all did not run. No valid invitation is expected.
export function coversBaseline(name, count, empty = false) {
  const { baseline } = targets[name];
  return count >= (empty ? Number(name !== 'signed_invitation_v2') : baseline);
}

export function inputs(name) {
  const { crate, test, paths } = targets[name];
  const tests = `crates/${crate}/tests`;
  const files = ['.github/workflows/invitation-fuzz.yml', 'fuzz/Cargo.toml', 'fuzz/Cargo.lock',
    'fuzz/deny.exceptions.toml', 'fuzz/run.mjs', 'fuzz/targets.mjs', 'fuzz/ci.mjs', 'fuzz/coverage.mjs',
    ...paths, `fuzz/fuzz_targets/${name}.rs`, `${tests}/${test}.rs`, `${tests}/support/${test}.rs`];
  if (name !== 'signed_invitation_v2') files.push('fuzz/replay.rs', `fuzz/seeds/${name}.hex`);
  return files;
}

export function plan(changed, exists) {
  const runs = [];
  for (const name of Object.keys(targets)) {
    const files = inputs(name);
    if (!changed || changed.some(path => files.includes(path))) {
      runs.push([name, changed && exists(name) ? '--replay' : '--compare']);
    }
  }
  return runs;
}
