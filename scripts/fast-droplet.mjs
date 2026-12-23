import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { copyFileSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { isIPv4 } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';

const program = 'sessionctl-fast-adapter';
const env = { PATH: process.env.PATH, HOME: process.env.HOME };
const stop = new AbortController();
const { signal } = stop;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const fresh = { mode: 0o600, flag: 'wx' };

class Failure extends Error {}
function check(ok, stage) {
  if (!ok) throw new Failure(stage);
}

// Neither command lines nor raw child output are safe diagnostics.
function run(stage, file, args, { input, ready, ...options } = {}) {
  return new Promise((accept, reject) => {
    const config = { timeout: 90000, signal, env, stdio: ['pipe', 'pipe', 'ignore'], ...options };
    config.signal?.throwIfAborted();
    const child = spawn(file, args, config);
    const fail = () => reject(new Failure(stage));
    child.on('error', fail);
    child.stdin.on('error', () => { child.kill(); fail(); });
    child.stdin.end(input);
    let output = Buffer.alloc(0);
    child.stdout?.on('data', chunk => {
      if (output.length + chunk.length > 65536) {
        child.kill();
        fail();
        return;
      }
      output = Buffer.concat([output, chunk]);
      if (ready && /(^|\n)authority_handoff=ready\n/.test(output)) ready();
    });
    child.on('close', code => code === 0 && !child.killed ? accept(output) : fail());
  });
}

function loadPackage(dir, target) {
  const path = resolve(dir, program);
  const stat = lstatSync(path);
  check(stat.isFile() && stat.size > 0 && stat.size <= 128 * 1024 * 1024, 'binary');
  const [platform, revision] = readFileSync(join(dir, 'BUILD.txt'), 'utf8').trim().split('\n');
  check(platform === target && /^[0-9a-f]{40}$/.test(revision), 'build metadata');
  const bytes = readFileSync(path);
  const hash = digest(bytes);
  check(readFileSync(join(dir, 'SHA256SUMS'), 'utf8').trim() === hash + '  ' + program, 'checksum');
  return { path, bytes, hash, revision };
}

function loopback(output) {
  const lines = output.toString().trim().split('\n');
  check(lines[0] === 'network=loopback' && lines.includes('byte_identity=pass') &&
    lines.includes('contract=connected-delivery-v1') && lines.includes('mode=fast-adapter-host') &&
    lines.includes('mode=fast-adapter-join') && lines.filter(l => l === 'status=complete').length === 2 &&
    lines.filter(l => l === 'selected_path=direct').length === 3, 'loopback evidence');
}

export function evidence(output, role, mode) {
  const lines = output.toString().trim().split('\n');
  const fields = key => lines.filter(l => l.startsWith(key + '=')).map(l => l.slice(key.length + 1));
  const matches = (key, value) => fields(key).length > 0 && fields(key).every(v => v === value);
  const valid = ok => check(ok, role + ' evidence');
  valid(matches('mode', 'fast-adapter-' + role) && matches('profile', 'fast-v1') &&
    matches('requested_path', mode) && matches('status', 'complete') && fields('status').length === 1);
  if (role === 'join') valid(matches('contract', 'connected-delivery-v1') && matches('byte_identity', 'pass'));
  const points = role === 'host' ? ['initial'] : ['initial', 'final'];
  valid(fields('path_observation').join(',') === points.join(','));
  const paths = fields('selected_path');
  valid(paths.length === points.length && fields('direct_available').length === points.length);
  return points.map((point, i) => {
    const index = lines.indexOf('path_observation=' + point);
    const path = paths[i];
    const direct = fields('direct_available')[i];
    valid(index >= 0 && lines[index + 1] === 'selected_path=' + path &&
      lines[index + 2] === 'direct_available=' + direct && ['true', 'false'].includes(direct));
    valid(mode === 'relay-only' ? path === 'relay' && direct === 'false' : ['direct', 'relay'].includes(path));
    return path;
  }).join('->');
}

async function scenario(local, remote, hostSide, mode, dir, ssh) {
  const [host, guest] = hostSide === 'local' ? [local, remote] : [remote, local];
  const abort = new AbortController();
  const pair = { signal: AbortSignal.any([signal, abort.signal]) };
  const ready = Promise.withResolvers();
  const file = hostSide + '-' + mode;
  const source = file + '.v2';
  const download = file + '.download';
  const imported = file + '.import.v2';
  const label = 'host=' + hostSide + ' mode=' + mode;
  console.log(label + ' starting');
  const serving = host(['host', mode, source], {
    ready: ready.resolve, timeout: 360000, ...pair,
  });
  let joining;
  let complete = false;
  try {
    await Promise.race([ready.promise, serving.then(() => { throw new Failure('early host exit'); })]);
    const path = join(dir, source);
    if (host === local) {
      const stat = lstatSync(path);
      check(stat.isFile() && stat.size > 0 && stat.size <= 256, 'local authority');
      await ssh('upload handoff', 'set -C; cat > ' + download, { input: readFileSync(path) });
    } else {
      const bytes = await ssh('download handoff', 'head -c 257 ' + source);
      check(bytes.length > 0 && bytes.length <= 256, 'remote authority');
      writeFileSync(join(dir, download), bytes, fresh);
    }
    const result = await guest(['import', mode, download, imported]);
    check(result.toString().trim() === 'authority_import=complete', 'import evidence');
    joining = guest(['join', mode, imported], pair);
    const [h, j] = await Promise.all([serving, joining]);
    console.log(label + ' host_path=' + evidence(h, 'host', mode) +
      ' join_path=' + evidence(j, 'join', mode) + ' status=pass');
    complete = true;
  } finally {
    abort.abort();
    await Promise.allSettled([serving, joining]);
    // Minimize leftover bearer files even if the later destroy fails.
    const files = [source, source + '.partial', download, imported, imported + '.partial'];
    for (const file of files) rmSync(join(dir, file), { force: true });
    try {
      await ssh('remote cleanup', 'rm -f -- ' + files.join(' '), { timeout: 20000 });
    } catch (error) {
      if (complete) throw error;
      console.error('Remote handoff cleanup unconfirmed. Verify Droplet removal.');
    }
  }
}

async function matrix(dir, client, server, ip) {
  const key = join(dir, 'key');
  const pins = join(dir, 'known_hosts');
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(300000)]);
    deadline.throwIfAborted();
    const answer = await Promise.race([
      prompt.question('In the Droplet console run cat /etc/ssh/ssh_host_ed25519_key.pub\nPaste its public line within five minutes: ',
        { signal: deadline }),
      new Promise((_, reject) => prompt.once('close', () => reject(new Failure('host key input closed')))),
    ]);
    const [type, value] = answer.trim().split(/\s+/);
    check(type === 'ssh-ed25519' && /^AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$/.test(value), 'host key');
    writeFileSync(pins, ip + ' ssh-ed25519 ' + value + '\n', fresh);
  } finally {
    prompt.close();
  }
  // All shell fragments use fixed words or locally generated file names.
  const ssh = (stage, command, options) => run(stage, 'ssh', [
    '-T', '-F', '/dev/null', '-i', key, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
    '-o', 'UserKnownHostsFile=' + pins, '-o', 'ConnectTimeout=15', 'smoke@' + ip,
    'umask 077; ' + command,
  ], options);
  const upload = await ssh('deploy', 'set -C; cat > ./adapter && chmod 700 ./adapter && sha256sum ./adapter',
    { input: server.bytes });
  check(upload.toString().trim() === server.hash + '  ./adapter', 'deployed checksum');
  const local = (args, options) => run('local ' + args[0], client.path,
    args.map((arg, i) => i < 2 ? arg : join(dir, arg)), { cwd: dir, ...options });
  const remote = (args, options) => ssh('droplet ' + args[0], 'exec timeout 350 ./adapter ' +
    args.map((arg, i) => i < 2 ? arg : '"$PWD/' + arg + '"').join(' '), options);
  loopback(await remote(['loopback']));
  for (const mode of ['auto', 'relay-only']) {
    for (const side of ['local', 'droplet']) await scenario(local, remote, side, mode, dir, ssh);
  }
}

async function provision(dir, operator_ip, client, server) {
  const name = 'session-smoke-' + randomBytes(8).toString('hex');
  const state = mkdtempSync(join(tmpdir(), name + '-'));
  let destroy = false;
  const tofu = (action, ...args) => {
    // Let state writes finish before teardown, including after Ctrl-C.
    const writing = action === 'apply' || action === 'destroy';
    return run('tofu ' + action, 'tofu', [action, ...args], {
      cwd: state, timeout: 300000, stdio: ['pipe', action === 'output' ? 'pipe' : 'ignore', 'ignore'],
      detached: writing, signal: writing ? undefined : signal,
      env: { ...env, DIGITALOCEAN_TOKEN: process.env.DIGITALOCEAN_TOKEN },
    });
  };
  try {
    for (const file of ['main.tf', '.terraform.lock.hcl']) {
      copyFileSync(new URL('../infra/do-smoke/' + file, import.meta.url), join(state, file));
    }
    const key = join(dir, 'key');
    await run('key generation', 'ssh-keygen', ['-q', '-t', 'ed25519', '-C', name, '-N', '', '-f', key]);
    const public_key = readFileSync(key + '.pub', 'utf8').trim();
    writeFileSync(join(state, 'run.auto.tfvars.json'), JSON.stringify({ name, operator_ip, public_key }), fresh);
    await tofu('init', '-input=false', '-lockfile=readonly');
    signal.throwIfAborted();
    console.log('Creating ' + name + ' in nyc3. Check for leftover resources if interrupted.');
    destroy = true;
    await tofu('apply', '-input=false', '-auto-approve');
    const ip = (await tofu('output', '-raw', 'ipv4')).toString().trim();
    check(isIPv4(ip), 'droplet address');
    await matrix(dir, client, server, ip);
  } catch (error) {
    if (destroy) console.error('Check DigitalOcean for any untracked resources named ' + name);
    throw error;
  } finally {
    if (destroy) {
      console.log('Destroying ' + name);
      try {
        await tofu('destroy', '-input=false', '-auto-approve');
      } catch {
        console.error('Verify removal in DigitalOcean. Private recovery state retained in ' + state);
        throw new Failure('destroy');
      }
    }
    rmSync(state, { recursive: true, force: true });
  }
}

async function main(args) {
  if (args.length === 2 && args[0] === '--loopback') {
    loopback(await run('loopback', resolve(args[1]), ['loopback']));
    console.log('loopback=pass');
    return;
  }
  check(args.length === 4 && args[0] === '--live' && isIPv4(args[1]) && process.env.DIGITALOCEAN_TOKEN,
    'usage: --loopback BINARY or --live OPERATOR_IPV4 LOCAL_PACKAGE LINUX_PACKAGE with DIGITALOCEAN_TOKEN');
  const target = { darwin: 'macos', linux: 'linux' }[process.platform];
  check(target, 'unsupported local platform');
  const client = loadPackage(args[2], target + '-' + process.arch);
  const server = loadPackage(args[3], 'linux-x64');
  check(client.revision === server.revision, 'mixed revisions');
  console.log('revision=' + client.revision + ' local=' + target + '-' + process.arch + ' remote=linux-x64');
  console.log('Billable Droplet. Public Fast uses plaintext test fixtures. Peers and N0 services can observe addresses, IDs, timing and volume.');
  const dir = mkdtempSync(join(tmpdir(), 'fast-smoke-'));
  try {
    loopback(await run('local loopback', client.path, ['loopback'], { cwd: dir }));
    await provision(dir, args[1], client, server);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const event of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(event, () => stop.abort());
  main(process.argv.slice(2)).catch(error => {
    console.error('Smoke failed at ' + (error instanceof Failure ? error.message : 'local setup or interruption'));
    process.exitCode = 1;
  });
}
