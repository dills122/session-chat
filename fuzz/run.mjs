// Local only. Keep libFuzzer diagnostics, generated units and failures private.
import { spawnSync } from 'node:child_process';
import {
  closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { parseArgs } from 'node:util';

const { values } = parseArgs({ options: {
  empty: { type: 'boolean' },
  seconds: { type: 'string', default: '30' },
  seed: { type: 'string', default: '20261225' },
} });
function bounded(value, maximum) {
  if (!/^[1-9][0-9]*$/.test(value) || Number(value) > maximum) {
    throw new Error(`expected an integer in 1..${maximum}`);
  }
  return Number(value);
}
const seconds = bounded(values.seconds, 300);
const seed = bounded(values.seed, 0xffffffff);
const root = new URL('../', import.meta.url);
const nightly = process.env.FUZZ_TOOLCHAIN ?? 'nightly-2026-08-11';
const work = mkdtempSync(join(tmpdir(), 'session-invitation-'));
const corpus = join(work, 'corpus');
const artifacts = join(work, 'artifacts');
mkdirSync(corpus);
mkdirSync(artifacts);
if (!values.empty) {
  for (const version of [1, 2]) {
    const fixture = new URL(`crates/session-protocol/tests/fixtures/signed-invitation-v${version}.hex`, root);
    const hex = readFileSync(fixture, 'utf8').trim();
    if (!/^(?:[0-9a-f]{2})+$/.test(hex)) throw new Error('invalid fixture');
    const bytes = Buffer.from(hex, 'hex');
    writeFileSync(join(corpus, `v${version}`), bytes);
    if (version === 2) {
      for (const len of [bytes.length - 1, bytes.length + 1, 511, 512, 513]) {
        const unit = Buffer.alloc(len);
        bytes.copy(unit);
        writeFileSync(join(corpus, `length-${len}`), unit);
      }
    }
  }
}

console.log(`Local directory: ${work}`);
const log = join(work, 'run.log');
function cargo(args, timeout) {
  const fd = openSync(log, 'a', 0o600);
  try {
    const result = spawnSync('cargo', [`+${nightly}`, ...args], {
      cwd: root, timeout, stdio: ['ignore', fd, fd],
      env: { ...process.env, CARGO_NET_OFFLINE: 'true', RUSTUP_AUTO_INSTALL: '0' },
    });
    if (result.status !== 0) throw new Error('local check failed, inspect private run.log');
  } finally {
    closeSync(fd);
  }
}

cargo(['metadata', '--format-version', '1', '--locked', '--offline', '--manifest-path', 'fuzz/Cargo.toml'], 30000);
const target = ['--no-cfg-fuzzing', 'signed_invitation_v2'];
const start = performance.now();
cargo(['fuzz', 'build', ...target], 300000);
const built = performance.now();
cargo(['fuzz', 'run', ...target, corpus, '--', `-seed=${seed}`, '-max_len=513',
  '-timeout=2', '-rss_limit_mb=1024', `-max_total_time=${seconds}`,
  '-print_final_stats=1', `-artifact_prefix=${artifacts}${sep}`], (seconds + 60) * 1000);
const end = performance.now();
const text = readFileSync(log, 'utf8');
function metric(pattern) {
  const match = text.match(pattern);
  if (!match) throw new Error('missing libFuzzer metric');
  return Number(match[1]);
}
console.log(JSON.stringify({
  seed, seconds, seeded: !values.empty, buildMs: Math.round(built - start),
  runMs: Math.round(end - built), executions: metric(/stat::number_of_executed_units:\s+(\d+)/),
  initialCoverage: metric(/INITED\s+cov: (\d+)/), finalCoverage: metric(/DONE\s+cov: (\d+)/),
  peakMiB: metric(/stat::peak_rss_mb:\s+(\d+)/),
}));
