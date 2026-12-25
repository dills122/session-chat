// Keep libFuzzer diagnostics, generated units and failures private.
import { spawnSync } from 'node:child_process';
import {
  closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, sep } from 'node:path';
import { parseArgs } from 'node:util';
import { coversBaseline, targets } from './targets.mjs';
import { compare, counters } from './coverage.mjs';

const { values } = parseArgs({ options: {
  target: { type: 'string', default: 'signed_invitation_v2' },
  empty: { type: 'boolean' },
  compare: { type: 'boolean' },
  replay: { type: 'boolean' },
  seconds: { type: 'string', default: '30' },
  seed: { type: 'string', default: '20261225' },
} });
if (values.compare && values.empty) throw new Error('choose --compare or --empty');
function bounded(value, maximum) {
  if (!/^[1-9][0-9]*$/.test(value) || Number(value) > maximum) {
    throw new Error(`expected an integer in 1..${maximum}`);
  }
  return Number(value);
}
const name = values.target;
if (!Object.hasOwn(targets, name)) throw new Error('unknown fuzz target');
const { crate, test, limit } = targets[name];
const invitation = name === 'signed_invitation_v2';
const seconds = bounded(values.seconds, 300);
const seed = bounded(values.seed, 0xffffffff);
const root = new URL('../', import.meta.url);
const nightly = process.env.FUZZ_TOOLCHAIN ?? 'nightly-2026-08-11';
const work = mkdtempSync(join(tmpdir(), `session-${name}-`));
const artifacts = join(work, 'artifacts');
mkdirSync(artifacts);
function seedCorpus(corpus) {
  if (!invitation) {
    const fixture = new URL(`fuzz/seeds/${name}.hex`, root);
    const lines = readFileSync(fixture, 'utf8').trim().split(/\r?\n/);
    for (const [index, line] of lines.entries()) {
      if (!/^(?:[0-9a-f]{2})+$/.test(line) || line.length > 2 * limit) throw new Error('invalid scenario seed');
      writeFileSync(join(corpus, String(index)), Buffer.from(line, 'hex'));
    }
    return;
  }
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

if (!process.env.GITHUB_ACTIONS) console.log(`Local directory: ${work}`);
const offline = { ...process.env, CARGO_NET_OFFLINE: 'true', RUSTUP_AUTO_INSTALL: '0' };
function cargo(args, timeout, log = join(work, 'run.log')) {
  const fd = openSync(log, 'a', 0o600);
  try {
    const result = spawnSync('cargo', [`+${nightly}`, ...args], {
      cwd: root, timeout, stdio: ['ignore', fd, fd],
      env: offline,
    });
    if (result.status !== 0) throw new Error(`cargo ${args[0]} failed, reproduce locally to inspect private logs`);
  } finally {
    closeSync(fd);
  }
}

cargo(['metadata', '--format-version', '1', '--locked', '--offline', '--manifest-path', 'fuzz/Cargo.toml'], 30000);
const target = ['--no-cfg-fuzzing', name];
const limits = [`-max_len=${limit}`, '-timeout=2', '-rss_limit_mb=1024', `-artifact_prefix=${artifacts}${sep}`];

function replay(corpus, empty, reference) {
  const prefix = invitation ? 'INVITATION' : 'SCENARIO';
  const env = { ...offline, [prefix + '_CORPUS']: corpus };
  if (reference) env[prefix + '_SEEDED_CORPUS'] = reference;
  else delete env[prefix + '_SEEDED_CORPUS'];
  const started = performance.now();
  const result = spawnSync('cargo', ['test', '--locked', '--offline', '-p', crate,
    '--test', test, '--', '--ignored', '--exact', 'replay_local_fuzz_corpus',
    '--nocapture'], { cwd: root, timeout: 120000, encoding: 'utf8', env });
  const metrics = { replayMs: Math.round(performance.now() - started) };
  const counts = result.stdout?.match(invitation
    ? /^units=(\d+) accepted=(\d+) distinct_refusals=(\d+)$/m
    : /^units=(\d+) outcomes=(\d+)$/m);
  if (result.status !== 0 || !counts || (!empty && !coversBaseline(name, Number(counts[2])))) {
    throw new Error('stable replay failed or missing seeded outcomes, reproduce locally');
  }
  metrics.units = Number(counts[1]);
  if (invitation) {
    metrics.accepted = Number(counts[2]);
    metrics.distinctRefusals = Number(counts[3]);
  } else {
    metrics.distinctOutcomes = Number(counts[2]);
  }
  if (reference) {
    const delta = result.stdout.match(invitation
      ? /^shared_refusals=(\d+) seeded_only=(\d+) empty_only=(\d+)$/m
      : /^shared_outcomes=(\d+) seeded_only=(\d+) empty_only=(\d+)$/m);
    if (!delta) throw new Error('missing replay comparison');
    metrics[invitation ? 'refusals' : 'outcomes'] = {
      shared: Number(delta[1]), seededOnly: Number(delta[2]), emptyOnly: Number(delta[3]),
    };
  }
  return metrics;
}

function trial(empty, reference) {
  const corpus = join(work, reference ? 'control' : 'corpus');
  const log = join(work, reference ? 'control.log' : 'run.log');
  mkdirSync(corpus);
  if (!empty) seedCorpus(corpus);
  const start = performance.now();
  cargo(['fuzz', 'run', ...target, corpus, '--', ...limits, `-seed=${seed}`,
    `-max_total_time=${seconds}`, '-print_final_stats=1'], (seconds + 60) * 1000, log);
  const runMs = Math.round(performance.now() - start);
  const text = readFileSync(log, 'utf8');
  function metric(pattern) {
    const match = text.match(pattern);
    if (!match) throw new Error('missing libFuzzer metric');
    return Number(match[1]);
  }
  const metrics = {
    target: name, seed, seconds, seeded: !empty, runMs, executions: metric(/stat::number_of_executed_units:\s+(\d+)/),
    initialCoverage: metric(/INITED\s+cov: (\d+)/), finalCoverage: metric(/DONE\s+cov: (\d+)/),
    peakMiB: metric(/stat::peak_rss_mb:\s+(\d+)/),
  };
  if (values.replay || values.compare) Object.assign(metrics, replay(corpus, empty, reference));
  console.log(JSON.stringify(metrics));
  return { corpus, units: metrics.units };
}

function coverage({ corpus, units }) {
  // Replay each side independently on the same instrumented build. Only
  // merge into a fresh directory, never into either discovery corpus.
  const output = corpus + '-merged';
  const control = corpus + '-coverage';
  mkdirSync(output);
  cargo(['fuzz', 'run', ...target, output, corpus, '--', ...limits,
    '-merge=1', `-merge_control_file=${control}`], 120000);
  return counters(readFileSync(control, 'utf8'), units);
}

const start = performance.now();
cargo(['fuzz', 'build', ...target], 300000);
console.log(JSON.stringify({ buildMs: Math.round(performance.now() - start) }));
const first = trial(Boolean(values.empty));
if (values.compare) {
  const control = trial(true, first.corpus);
  const started = performance.now();
  const coveragePoints = compare(coverage(first), coverage(control));
  console.log(JSON.stringify({ coveragePoints, comparisonMs: Math.round(performance.now() - started) }));
}
