import test from 'node:test';
import assert from 'node:assert/strict';
import { coversBaseline, plan, targets } from './targets.mjs';

test('protocol changes exercise both consumers, storage only its own', () => {
  assert.deepEqual(plan(['crates/session-protocol/src/lib.rs'], () => true),
    [['envelope_encoding', '--replay'], ['inbox_history', '--replay']]);
  assert.deepEqual(plan(['crates/session-storage/src/lib.rs'], () => true),
    [['inbox_history', '--replay']]);
  assert.deepEqual(plan(['crates/session-protocol/src/invitation.rs'], () => true),
    [['signed_invitation_v2', '--replay']]);
  assert.deepEqual(plan(['docs/GENERATED_TESTING.md'], () => false), []);
});

test('each new target gets its own control, scheduled runs compare all', () => {
  const all = plan();
  assert.equal(all.length, 5);
  assert.ok(all.every(([, mode]) => mode === '--compare'));
  assert.deepEqual(plan(['fuzz/run.mjs'], name => name === 'signed_invitation_v2'),
    [['signed_invitation_v2', '--replay'], ['envelope_encoding', '--compare'], ['inbox_history', '--compare'],
      ['join_history', '--compare'], ['join_wire', '--compare']]);
  assert.deepEqual(plan(['fuzz/seeds/inbox_history.hex'], () => false),
    [['inbox_history', '--compare']]);
});

test('seeded scenarios must retain the entire portable baseline', () => {
  assert.equal(coversBaseline('envelope_encoding', 14), false);
  assert.equal(coversBaseline('envelope_encoding', 15), true);
  assert.equal(coversBaseline('inbox_history', 7), false);
  assert.equal(coversBaseline('inbox_history', 8), true);
  assert.equal(coversBaseline('signed_invitation_v2', 0), false);
  assert.equal(coversBaseline('signed_invitation_v2', 1), true);
});

test('join history has an independent baseline and build feature', () => {
  const path = 'crates/session-inviter-transaction/src/lib.rs';
  assert.deepEqual(plan([path], () => false), [['join_history', '--compare']]);
  assert.deepEqual(plan([path], () => true), [['join_history', '--replay']]);
  assert.deepEqual(plan(['fuzz/seeds/join_history.hex'], () => true), [['join_history', '--replay']]);
  assert.equal(coversBaseline('join_history', 17), false);
  assert.equal(coversBaseline('join_history', 18), true);
  assert.deepEqual(Object.keys(targets).filter(name => targets[name].feature), ['join_history']);
});

test('the protected join codec selects only its own scenario', () => {
  const path = 'crates/session-protocol/src/protected_join.rs';
  assert.deepEqual(plan([path], () => false), [['join_wire', '--compare']]);
  assert.deepEqual(plan([path], () => true), [['join_wire', '--replay']]);
  for (const own of ['crates/session-protocol/tests/join_wire.rs',
    'crates/session-protocol/tests/support/join_wire.rs',
    'fuzz/fuzz_targets/join_wire.rs', 'fuzz/seeds/join_wire.hex']) {
    assert.deepEqual(plan([own], () => true), [['join_wire', '--replay']]);
  }
  assert.equal(coversBaseline('join_wire', 52), false);
  assert.equal(coversBaseline('join_wire', 53), true);
});
