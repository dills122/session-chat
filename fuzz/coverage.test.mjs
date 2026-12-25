import assert from 'node:assert/strict';
import test from 'node:test';
import { compare, counters } from './coverage.mjs';

test('compares actual counter IDs even when totals match', () => {
  const seeded = counters('2\n0\nprivate-a\nprivate-b\nFT 0 2 3\nCOV 0 0 7\nCOV 1 7 8\n', 2);
  const empty = counters('COV 0 9 7 0\n', 1);
  assert.deepEqual(compare(seeded, empty), { shared: 2, seededOnly: 1, emptyOnly: 1 });
});

test('a file can add zero counters, but missing or malformed records fail', () => {
  const ids = counters('COV 0 2\nCOV 1\n', 2);
  assert.deepEqual(compare(ids, ids), { shared: 1, seededOnly: 0, emptyOnly: 0 });
  for (const control of ['COV 0 1', 'COV 0 1\nCOV 0 2', 'COV 0 1\nCOV 1 x', 'COV 0\nCOV 1']) {
    assert.throws(() => counters(control, 2));
  }
});
