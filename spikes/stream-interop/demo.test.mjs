import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { execute, parse, plan } from './demo.mjs';

const DEMO = fileURLToPath(new URL('./demo.mjs', import.meta.url));
// No PATH, so a mistake here cannot start a build.
const demo = (...args) =>
  spawnSync(process.execPath, [DEMO, ...args], { encoding: 'utf8', env: { PATH: '' } });

test('only the exact options are accepted, before anything starts', () => {
  assert.deepEqual(parse([]), { rounds: '3' });
  for (const rounds of '12345678') assert.deepEqual(parse(['--rounds', rounds]), { rounds });
  assert.deepEqual(parse(['--help']), { help: true });
  for (const args of [
    ['--rounds'], ['--rounds', ''], ['--rounds', '0'], ['--rounds', '9'], ['--rounds', '03'],
    ['--rounds', '3 '], ['--rounds', '3\n'], ['--rounds=3'], ['--rounds', '3', '3'], ['3'],
    ['--help', '--rounds'], ['--rounds', '3', '--help'], ['--all'], [''],
  ]) {
    assert.equal(parse(args), undefined, JSON.stringify(args));
    const { status, stdout, stderr } = demo(...args);
    assert.deepEqual([status, stdout], [2, '']);
    assert.match(stderr, /^usage: /);
  }
  const { status, stdout, stderr } = demo('--help');
  assert.deepEqual([status, stderr], [0, '']);
  assert.match(stdout, /^usage: /);
});

test('a missing toolchain fails with a short reason', () => {
  const { status, stderr } = demo();
  assert.equal(status, 1);
  assert.match(stderr, /cargo was not found/);
  assert.doesNotMatch(stderr, /at .*demo\.mjs:/);
});

test('each combination runs every case, and both closers where both programs can', () => {
  const [original, host, guest] = ['original', 'host', 'guest'].map((name) => path.resolve(name));
  const steps = plan({ original, host, guest }, '5');
  const cases = [['--test', 'all'], ['--test', 'guest-trailing-byte']];
  const dialogues = [['--dialogue', '5', 'host'], ['--dialogue', '5', 'guest']];
  for (const [files, runs] of [
    [['self-control', original], [...cases, ...dialogues]],
    [['pair', original, guest], [...cases, ...dialogues]],
    // This host has no dialogue yet.
    [['reverse', host, original], cases],
    [['pair', host, guest], cases],
  ]) {
    for (const run of runs) {
      const args = JSON.stringify([...files, ...run]);
      const found = steps.filter((step) => JSON.stringify(step.args) === args);
      assert.deepEqual(found.map((step) => step.expected), [0], args);
    }
  }
  assert.deepEqual(
    steps.filter((step) => step.expected !== 0).map(({ args, expected }) => [args, expected]),
    [
      [['pair', original, original], 1],
      [['pair', guest, original], 1],
      [['pair', original, host], 1],
      [['reverse', guest, original], 1],
    ],
  );
  assert.equal(steps.length, 16);
});

test('only the expected exit status in time lets the next step run', () => {
  const exits = (status, expected) => ({
    name: 'child', args: ['-e', `process.exit(${status})`], expected,
  });
  const quiet = { stdio: 'ignore', say: () => {} };
  const run = (steps, limit = 20_000) => execute(process.execPath, steps, limit, quiet);
  assert.equal(run([exits(0, 0), exits(1, 1)]), 2);
  assert.throws(() => run([exits(0, 0), exits(1, 0)]), /child: expected exit 0, got 1/);
  assert.throws(() => run([exits(0, 1)]), /expected exit 1, got 0/);
  const stalled = { name: 'stall', args: ['-e', 'setInterval(() => {}, 1000)'], expected: 0 };
  assert.throws(() => run([stalled], 500), /stall: the time limit passed/);
  assert.throws(() => execute(path.resolve('missing'), [exits(0, 0)], 20_000, quiet), /could not/);
});
