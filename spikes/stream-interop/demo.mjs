// Builds the real local stream programs from this checkout and runs them through
// the launcher. DEMO.md is the contract.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const BUILD_LIMIT = 30 * 60_000;
const RUN_LIMIT = 5 * 60_000;
const USAGE = `usage: node spikes/stream-interop/demo.mjs [--rounds N]
       node spikes/stream-interop/demo.mjs --help
Builds the local stream programs offline, then runs them against each other with
synthetic messages. Starts no network service and reads no input.
N: rounds in each dialogue, one digit from 1 to 8. The default is 3.
Exit: 0 all steps as expected, 1 a build or step failed, 2 wrong options.
`;

const manifest = (folder) => ['--manifest-path', path.join(ROOT, 'spikes', folder, 'Cargo.toml')];
const PROGRAMS = {
  launcher: {
    target: 'stream-interop',
    args: [
      ...manifest('stream-interop'),
      '--target-dir', path.join(ROOT, 'target', 'stream-interop'),
    ],
  },
  original: { target: 'local_stream', args: ['-p', 'sessionctl', '--example', 'local_stream'] },
  host: { target: 'stream-host', args: manifest('stream-host') },
  guest: { target: 'stream-guest', args: manifest('stream-guest') },
};

export function parse(args) {
  if (args.length === 0) return { rounds: '3' };
  if (args.length === 1 && args[0] === '--help') return { help: true };
  // Without the m flag, $ matches only at the very end.
  if (args.length === 2 && args[0] === '--rounds' && /^[1-8]$/.test(args[1])) {
    return { rounds: args[1] };
  }
  return undefined;
}

// Every launcher run, in order. `expected` is its exit status.
export function plan({ original, host, guest }, rounds) {
  const runs = [
    ['--test', 'all'],
    ['--test', 'guest-trailing-byte'],
    ['--dialogue', rounds, 'host'],
    ['--dialogue', rounds, 'guest'],
  ];
  const combinations = [
    ['original host, original guest (control)', ['self-control', original]],
    ['original host, independent guest', ['pair', original, guest]],
    ['independent host, original guest', ['reverse', host, original]],
    ['independent host, independent guest', ['pair', host, guest]],
  ];
  const wrongGuest = 'the guest file did not refuse the host role';
  const wrong = [
    ['one program given twice', ['pair', original, original], 'the two files could not be told apart'],
    ['original given as the separate guest', ['pair', guest, original], wrongGuest],
    ['host given as the guest', ['pair', original, host], wrongGuest],
    ['guest given as the host', ['reverse', guest, original], 'the host file did not refuse the guest role'],
  ];
  return [
    ...combinations.flatMap(([name, files]) => runs.map((run) => ({
      name: `${name}, ${run.join(' ')}`, args: [...files, ...run], expected: 0,
    }))),
    ...wrong.map(([name, args, reason]) => ({
      name: `${name}, must be refused`, args, expected: 1,
      refusal: `${args[0]}: FAILED before launch | ${reason}`,
    })),
  ];
}

// One shared deadline. spawnSync treats a timeout of zero as none.
function child(name, program, args, deadline, options) {
  const timeout = Math.ceil(deadline - performance.now());
  if (timeout <= 0) throw new Error(`${name}: the time limit passed`);
  const result = spawnSync(program, args, { cwd: ROOT, timeout, ...options });
  if (program === 'cargo' && result.error?.code === 'ENOENT') {
    throw new Error('cargo was not found. Install the pinned Rust toolchain first.');
  }
  if (result.error?.code === 'ETIMEDOUT') throw new Error(`${name}: the time limit passed`);
  if (result.error) throw new Error(`${name}: could not start or read the program`);
  return result;
}

export function execute(launcher, steps, limit = RUN_LIMIT, { stdio, say = console.log } = {}) {
  const deadline = performance.now() + limit;
  for (const { name, args, expected, refusal } of steps) {
    say(`\n${name}`);
    // Exit 1 alone also covers failures after the opt-in.
    const options = expected === 1
      ? { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', maxBuffer: 1024 }
      : { stdio: stdio ?? ['ignore', 'inherit', 'inherit'] };
    const { status, signal, stdout } = child(name, launcher, args, deadline, options);
    if (status !== expected) {
      throw new Error(`${name}: expected exit ${expected}, got ${status ?? signal}`);
    }
    if (expected === 1) {
      if (!refusal || stdout !== `${refusal}\n`) {
        throw new Error(`${name}: expected the specific refusal before launch`);
      }
      say(refusal);
    }
  }
  return steps.length;
}

// Cargo names the file it built, with any suffix or custom target folder.
function build(name, { target, args }, deadline) {
  console.log(`building ${name}`);
  const result = child(name, 'cargo', [
    'build', '-j', '2', '--locked', '--offline', ...args,
    '--message-format', 'json-render-diagnostics',
  ], deadline, { stdio: ['ignore', 'pipe', 'inherit'], encoding: 'utf8', maxBuffer: 2 ** 26 });
  if (result.status !== 0) {
    throw new Error(`${name}: the build failed. Nothing was fetched. DEMO.md says how to get missing dependencies.`);
  }
  const file = result.stdout.split('\n')
    .filter((line) => line.startsWith('{'))
    .map((line) => JSON.parse(line))
    .findLast((message) => message.target?.name === target && message.executable)?.executable;
  if (!file) throw new Error(`${name}: cargo named no program`);
  console.log(`${name} sha256 ${createHash('sha256').update(readFileSync(file)).digest('hex')}`);
  return file;
}

function main() {
  const options = parse(process.argv.slice(2));
  if (!options) {
    process.stderr.write(USAGE);
    return 2;
  }
  if (options.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  try {
    const deadline = performance.now() + BUILD_LIMIT;
    const files = Object.fromEntries(
      Object.entries(PROGRAMS).map(([name, program]) => [name, build(name, program, deadline)]),
    );
    const count = execute(files.launcher, plan(files, options.rounds));
    console.log(`\ndemo: ${count} of ${count} steps as expected | 4 of 4 combinations | peer identity unverified on both sides`);
    return 0;
  } catch (error) {
    console.error(`demo: FAILED | ${error.message}`);
    return 1;
  }
}

// Compare what the system calls both files. A drive letter in another case must
// not turn the command into a silent success.
const same = (left, right) => realpathSync.native(left) === realpathSync.native(right);
if (process.argv[1] && same(process.argv[1], fileURLToPath(import.meta.url))) {
  process.exitCode = main();
}
