import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { coversBaseline, inputs, plan, targets } from './targets.mjs';

test('protocol changes exercise their consumers, storage only its own', () => {
  assert.deepEqual(plan(['crates/session-protocol/src/lib.rs'], () => true),
    [['envelope_encoding', '--replay'], ['inbox_history', '--replay'], ['local_stream', '--replay']]);
  assert.deepEqual(plan(['crates/session-storage/src/lib.rs'], () => true),
    [['inbox_history', '--replay']]);
  assert.deepEqual(plan(['crates/session-protocol/src/invitation.rs'], () => true),
    [['signed_invitation_v2', '--replay'], ['local_stream', '--replay']]);
  assert.deepEqual(plan(['docs/GENERATED_TESTING.md'], () => false), []);
});

test('each new target gets its own control, scheduled runs compare all', () => {
  const all = plan();
  assert.equal(all.length, 7);
  assert.ok(all.every(([, mode]) => mode === '--compare'));
  assert.deepEqual(plan(['fuzz/run.mjs'], name => name === 'signed_invitation_v2'),
    [['signed_invitation_v2', '--replay'], ['envelope_encoding', '--compare'], ['inbox_history', '--compare'],
      ['join_history', '--compare'], ['join_wire', '--compare'], ['admission_history', '--compare'],
      ['local_stream', '--compare']]);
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
  assert.deepEqual(Object.keys(targets).filter(name => targets[name].feature),
    ['join_history', 'admission_history']);
});

test('the protected join codec selects both profiles', () => {
  const path = 'crates/session-protocol/src/protected_join.rs';
  assert.deepEqual(plan([path], () => false), [['join_wire', '--compare'], ['local_stream', '--compare']]);
  assert.deepEqual(plan([path], () => true), [['join_wire', '--replay'], ['local_stream', '--replay']]);
  for (const own of ['crates/session-protocol/tests/join_wire.rs',
    'crates/session-protocol/tests/support/join_wire.rs',
    'fuzz/fuzz_targets/join_wire.rs', 'fuzz/seeds/join_wire.hex']) {
    assert.deepEqual(plan([own], () => true), [['join_wire', '--replay']]);
  }
  assert.equal(coversBaseline('join_wire', 52), false);
  assert.equal(coversBaseline('join_wire', 53), true);
});

test('local stream inputs select one bounded parser target with a paired introduction', () => {
  for (const path of ['crates/session-protocol/src/local_stream.rs',
    'crates/session-protocol/tests/local_stream.rs', 'crates/session-protocol/tests/support/local_stream.rs',
    'fuzz/fuzz_targets/local_stream.rs', 'fuzz/seeds/local_stream.hex']) {
    assert.deepEqual(plan([path], () => false), [['local_stream', '--compare']]);
    assert.deepEqual(plan([path], () => true), [['local_stream', '--replay']]);
  }
  assert.equal(coversBaseline('local_stream', 13), false);
  assert.equal(coversBaseline('local_stream', 14), true);
});

test('admission histories follow every crate they run', () => {
  const own = ['crates/admission-capability/src/lib.rs', 'crates/admission-capability/Cargo.toml',
    'crates/admission-capability/tests/admission_history.rs',
    'crates/admission-capability/tests/support/admission_history.rs',
    'crates/admission-capability/tests/support/admission_history/host.rs',
    'crates/admission-capability/tests/support/admission_history/model.rs',
    'crates/session-admission/src/lib.rs', 'crates/session-core/src/lib.rs',
    'crates/session-crypto-hpke/src/lib.rs', 'crates/session-crypto-mls/src/lib.rs',
    'fuzz/fuzz_targets/admission_history.rs', 'fuzz/seeds/admission_history.hex'];
  for (const path of own) {
    assert.deepEqual(plan([path], () => true), [['admission_history', '--replay']]);
    assert.deepEqual(plan([path], () => false), [['admission_history', '--compare']]);
  }
  assert.equal(coversBaseline('admission_history', 69), false);
  assert.equal(coversBaseline('admission_history', 70), true);
});

test('a control may find less than the baseline but never nothing', () => {
  for (const name of Object.keys(targets).filter(name => name !== 'signed_invitation_v2')) {
    assert.equal(coversBaseline(name, 0, true), false);
    assert.equal(coversBaseline(name, 1, true), true);
  }
  assert.equal(coversBaseline('signed_invitation_v2', 0, true), true);
});

// A selected path that never starts the workflow would skip its target silently.
const workflow = readFileSync(new URL('../.github/workflows/invitation-fuzz.yml', import.meta.url), 'utf8');

function unwatched(text) {
  const block = text.replaceAll('\r\n', '\n').match(/^ {2}pull_request:\n {4}paths:\n((?: {6}- '[^']+'\n)+)/m);
  const globs = [...block[1].matchAll(/'([^']+)'/g)].map(([, glob]) =>
    new RegExp(`^${glob.replaceAll('.', '\\.').replace(/\*+/g, stars => stars === '*' ? '[^/]*' : '.*')}$`));
  const paths = new Set(Object.keys(targets).flatMap(inputs));
  return [...paths].filter(path => !globs.some(glob => glob.test(path)));
}

test('the workflow starts for every input the selector knows', () => {
  assert.deepEqual(unwatched(workflow), []);
  for (const path of Object.keys(targets).flatMap(inputs)) {
    assert.ok(existsSync(new URL(`../${path}`, import.meta.url)), `${path} is missing`);
  }
});

test('a missing workflow path is found with either line ending', () => {
  const path = 'crates/session-core/src/lib.rs';
  for (const ending of ['\n', '\r\n']) {
    const text = workflow.replace(/\r?\n/g, ending);
    assert.deepEqual(unwatched(text), []);
    const without = text.replace(`      - '${path}'${ending}`, '');
    assert.notEqual(without, text);
    assert.deepEqual(unwatched(without), [path]);
  }
});
