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
};

// Stable replay counts accepted vectors for invitations and distinct
// width pairs, model observations or checked rules for generated scenarios.
export function coversBaseline(name, count) {
  return count >= targets[name].baseline;
}

export function plan(changed, exists) {
  const common = ['.github/workflows/invitation-fuzz.yml', 'fuzz/Cargo.toml', 'fuzz/Cargo.lock',
    'fuzz/deny.exceptions.toml', 'fuzz/run.mjs', 'fuzz/targets.mjs', 'fuzz/ci.mjs', 'fuzz/coverage.mjs'];
  const runs = [];
  for (const [name, { crate, test, paths }] of Object.entries(targets)) {
    const tests = `crates/${crate}/tests`;
    const inputs = [...common, ...paths, `fuzz/fuzz_targets/${name}.rs`,
      `${tests}/${test}.rs`, `${tests}/support/${test}.rs`];
    if (name !== 'signed_invitation_v2') inputs.push('fuzz/replay.rs', `fuzz/seeds/${name}.hex`);
    if (!changed || changed.some(path => inputs.includes(path))) {
      runs.push([name, changed && exists(name) ? '--replay' : '--compare']);
    }
  }
  return runs;
}
