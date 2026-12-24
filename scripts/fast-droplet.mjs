import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync, constants, copyFileSync, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync,
  readSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { isIPv4 } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join, relative, resolve, sep } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const chatDriver = fileURLToPath(new URL('./chat_driver.py', import.meta.url));
const chatBridge = fileURLToPath(new URL('./chat_droplet.py', import.meta.url));
const env = { PATH: process.env.PATH, HOME: process.env.HOME };
const stop = new AbortController();
const { signal } = stop;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const fresh = { mode: 0o600, flag: 'wx' };

class Failure extends Error {}
function check(ok, stage) {
  if (!ok) throw new Failure(stage);
}

function privateRunDir(prefix) {
  const base = realpathSync(tmpdir());
  const checkout = realpathSync(fileURLToPath(new URL('../', import.meta.url)));
  const path = relative(checkout, base);
  check(path === '..' || path.startsWith('..' + sep), 'temporary directory inside checkout');
  return mkdtempSync(join(base, prefix));
}

// Read the same regular file we checked. Never follow a link or wait on a FIFO.
function readRegularFile(path, limit, stage, ownerOnly = false) {
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    check(stat.isFile() && stat.size > 0 && stat.size <= limit, stage);
    if (ownerOnly) check(stat.uid === process.getuid() && !(stat.mode & 0o077), stage);
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset);
      if (!count) break;
      offset += count;
    }
    check(offset === stat.size, stage);
    return bytes.subarray(0, stat.size);
  } catch {
    throw new Failure(stage);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

// Only report fixed labels. Provider errors can contain inputs or URLs.
export function provisionProblem(message) {
  const resource = message.match(/digitalocean_(ssh_key|firewall|droplet)\./)?.[1] ?? 'provider';
  const status = message.match(/\b([45]\d\d)\b/)?.[1] ?? 'unknown';
  const reason = [
    [/forbidden|scope|access denied|not authorized|unauthorized/i, 'access'],
    [/invalid.*key|key.*invalid|fingerprint/i, 'SSH key'],
    [/already.*(use|exists|taken)/i, 'conflict'],
    [/not available|unavailable|capacity/i, 'availability'],
    [/quota|limit exceeded/i, 'quota'],
    [/timeout|timed out|connection|network|lookup/i, 'network'],
    [/invalid|expected|unsupported|validation/i, 'configuration'],
    [/project/i, 'project'],
    [/plugin|schema/i, 'plugin'],
    [/lock|state/i, 'state'],
  ].find(([pattern]) => pattern.test(message))?.[1] ?? 'unknown';
  return [resource, status, reason].join(' / ');
}

// Neither command lines nor raw child output are safe diagnostics.
function run(stage, file, args, { input, ready, ...options } = {}) {
  return new Promise((accept, reject) => {
    const config = { timeout: 90000, signal, env, stdio: ['pipe', 'pipe', 'ignore'], ...options };
    config.signal?.throwIfAborted();
    const child = spawn(file, args, config);
    let diagnostic = '';
    child.stderr?.on('data', chunk => {
      if (diagnostic.length < 8192) diagnostic += chunk.toString().slice(0, 8192 - diagnostic.length);
    });
    const fail = () => reject(new Failure(diagnostic ? stage + ' (' + provisionProblem(diagnostic) + ')' : stage));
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

const binaryLimit = 128 * 1024 * 1024;

function loadPackage(dir, target, program) {
  const path = resolve(dir, program);
  const metadata = name => readRegularFile(join(dir, name), 4096, 'package metadata').toString().trim();
  const [platform, revision] = metadata('BUILD.txt').split('\n');
  check(platform === target && /^[0-9a-f]{40}$/.test(revision), 'build metadata');
  const bytes = readRegularFile(path, binaryLimit, 'binary');
  const hash = digest(bytes);
  check(metadata('SHA256SUMS') === hash + '  ' + program, 'checksum');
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
      const input = readRegularFile(path, 256, 'local authority', true);
      await ssh('upload handoff', 'set -C; cat > ' + download, { input });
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

async function matrix(dir, client, server, ip, marker) {
  const key = join(dir, 'key');
  const pins = join(dir, 'known_hosts');
  writeFileSync(pins, '', fresh);
  // All shell fragments use fixed words or locally generated file names.
  const sshArgs = policy => [
    '-F', '/dev/null', '-i', key, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
    '-o', 'ForwardAgent=no', '-o', 'UpdateHostKeys=no', '-o', 'HostKeyAlgorithms=ssh-ed25519',
    '-o', 'StrictHostKeyChecking=' + policy, '-o', 'GlobalKnownHostsFile=/dev/null',
    '-o', 'UserKnownHostsFile=' + pins, '-o', 'ConnectTimeout=15', 'smoke@' + ip,
  ];
  const connect = (policy, stage, command, options) => run(stage, 'ssh',
    ['-T', ...sshArgs(policy), 'umask 077; ' + command], options);
  // Trust the first key only for a read-only boot probe. The host must
  // return the independent cloud-init marker before any upload or handoff.
  console.log('Waiting for SSH and cloud-init');
  const boot = AbortSignal.any([signal, AbortSignal.timeout(150000)]);
  for (let attempt = 1; ; attempt++) {
    let response;
    try {
      response = await connect('accept-new', 'SSH bootstrap', 'cat /run/session-smoke-ready',
        { signal: boot, timeout: 18000 });
    } catch (error) {
      if (attempt >= 30 || boot.aborted || !(error instanceof Failure)) throw error;
      await delay(3000, undefined, { signal: boot });
      continue;
    }
    check(response.toString().trim() === marker && lstatSync(pins).size > 0, 'Droplet identity');
    break;
  }
  const ssh = connect.bind(null, 'yes');
  console.log('Droplet verified, deploying ' + client.program);
  const upload = await ssh('deploy', 'set -C; cat > ./adapter && chmod 700 ./adapter && sha256sum ./adapter',
    { input: server.bytes });
  check(upload.toString().trim() === server.hash + '  ./adapter', 'deployed checksum');
  if (client.program === 'sessionctl-chat') {
    for (const side of ['local', 'droplet']) {
      const stage = 'chat host=' + side;
      console.log(stage + ' starting');
      // Use the same pinned SSH options for interactive PTYs and binary copies.
      const result = await run(stage, 'python3', ['-Bs', chatBridge, side, ...sshArgs('yes')],
        { cwd: dir, timeout: 360000 });
      check(result.toString().trim() === 'chat=pass', stage + ' evidence');
      console.log(stage + ' status=pass');
    }
    return;
  }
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
  const state = privateRunDir(name + '-');
  let destroy = false;
  const tofu = (action, ...args) => {
    // Let state writes finish before teardown, including after Ctrl-C.
    const writing = action === 'apply' || action === 'destroy';
    return run('tofu ' + action, 'tofu', [action, '-no-color', ...args], {
      cwd: state, timeout: 300000, stdio: ['pipe', action === 'output' ? 'pipe' : 'ignore', 'pipe'],
      detached: writing, signal: writing ? undefined : signal,
      env: writing ? { ...env, DIGITALOCEAN_TOKEN: process.env.DIGITALOCEAN_TOKEN } : env,
    });
  };
  try {
    for (const file of ['main.tf', '.terraform.lock.hcl']) {
      copyFileSync(new URL('../infra/do-smoke/' + file, import.meta.url), join(state, file));
    }
    const key = join(dir, 'key');
    await run('key generation', 'ssh-keygen', ['-q', '-t', 'ed25519', '-C', name, '-N', '', '-f', key]);
    const public_key = readFileSync(key + '.pub', 'utf8').trim();
    const boot_marker = randomBytes(32).toString('hex');
    writeFileSync(join(state, 'run.auto.tfvars.json'),
      JSON.stringify({ name, operator_ip, public_key, boot_marker }), fresh);
    await tofu('init', '-input=false', '-lockfile=readonly');
    signal.throwIfAborted();
    console.log('Creating ' + name + ' in nyc3. Check for leftover resources if interrupted.');
    destroy = true;
    await tofu('apply', '-input=false', '-auto-approve');
    const ip = (await tofu('output', '-raw', 'ipv4')).toString().trim();
    check(isIPv4(ip), 'droplet address');
    await matrix(dir, client, server, ip, boot_marker);
  } catch (error) {
    if (destroy) console.error('Check DigitalOcean for any untracked resources named ' + name);
    throw error;
  } finally {
    if (destroy) {
      console.log('Destroying ' + name);
      try {
        await tofu('destroy', '-input=false', '-auto-approve');
      } catch {
        console.error('Verify removal in DigitalOcean. Recovery folder under the system temp directory: ' + basename(state));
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
  const chat = args[0] === '--live-chat';
  const program = chat ? 'sessionctl-chat' : 'sessionctl-fast-adapter';
  check(args.length === 4 && (chat || args[0] === '--live') && isIPv4(args[1]) && process.env.DIGITALOCEAN_TOKEN,
    'usage: --loopback BINARY or --live[-chat] OPERATOR_IPV4 LOCAL_PACKAGE LINUX_PACKAGE with DIGITALOCEAN_TOKEN');
  const target = { darwin: 'macos', linux: 'linux' }[process.platform];
  check(target, 'unsupported local platform');
  const client = loadPackage(args[2], target + '-' + process.arch, program);
  const server = loadPackage(args[3], 'linux-x64', program);
  check(client.revision === server.revision, 'mixed revisions');
  console.log('revision=' + client.revision + ' local=' + target + '-' + process.arch + ' remote=linux-x64');
  console.log('Billable Droplet. Public Fast uses plaintext test fixtures. Peers and N0 services can observe addresses, IDs, timing and volume.');
  const dir = privateRunDir('fast-smoke-');
  try {
    // Preserve executable permissions and macOS quarantine metadata. Recheck
    // the private copy before executing it, even if the source was replaced.
    const path = join(dir, program);
    await run('stage local adapter', '/bin/cp', ['-P', client.path, path]);
    check(digest(readRegularFile(path, binaryLimit, 'staged binary')) === client.hash, 'staged checksum');
    if (chat) {
      const result = await run('chat preflight', 'python3', ['-Bs', chatDriver, '--check', path], { cwd: dir });
      check(result.toString().trim() === 'chat_driver=check status=pass', 'chat preflight');
    } else {
      loopback(await run('local loopback', path, ['loopback'], { cwd: dir }));
    }
    await provision(dir, args[1], { path, program }, server);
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
