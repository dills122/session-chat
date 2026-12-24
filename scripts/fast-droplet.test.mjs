import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { evidence, provisionProblem } from './fast-droplet.mjs';

test('provider diagnostics include only resource class, status and fixed reason', () => {
  assert.equal(provisionProblem('POST /fake-token 403 Forbidden\n with digitalocean_ssh_key.run'),
    'ssh_key / 403 / access');
  assert.equal(provisionProblem('secret-material'), 'provider / unknown / unknown');
});

const adapter = `#!/bin/sh
set -e
umask 077
test -z "$DIGITALOCEAN_TOKEN"
echo "$1" >> "$HOME/steps"
echo secret-diagnostic >&2
snapshot() {
  echo path_observation="$1"
  echo selected_path=relay
  echo direct_available=false
}
case "$1" in
  loopback)
    echo network=loopback
    echo mode=fast-adapter-host
    echo mode=fast-adapter-join
    echo contract=connected-delivery-v1
    echo byte_identity=pass
    for i in 1 2 3; do echo selected_path=direct; done
    echo status=complete
    echo status=complete
    exit 0 ;;
  import)
    test "$(cat "$3")" = "secret-authority-$2"
    test ! -e "$4"
    cat "$3" > "$4"
    echo authority_import=complete
    exit 0 ;;
  host)
    test ! -e "$3"
    echo "secret-authority-$2" > "$3"
    if test -e "$HOME/public-file"; then chmod 644 "$3"; fi
    if test -e "$HOME/linked-file"; then
      mv "$3" "$3.copy"
      ln -s "$3.copy" "$3"
    fi
    if test -e "$HOME/oversize" || { test -e "$HOME/remote-oversize" && test "$PWD" = "$HOME/remote"; }; then
      head -c 257 /dev/zero > "$3"
    fi
    echo metadata=fixture
    echo authority_handoff=ready
    for i in 1 2 3 4 5 6 7 8 9 10; do test -f "$HOME/done" && break; sleep 0.2; done
    rm "$HOME/done"
    snapshot initial ;;
  join)
    test "$(cat "$3")" = "secret-authority-$2"
    snapshot initial
    snapshot final
    echo contract=connected-delivery-v1
    echo byte_identity=pass
    touch "$HOME/done"
    if test -e "$HOME/join-fail"; then exit 1; fi ;;
esac
echo mode=fast-adapter-"$1"
echo profile=fast-v1
echo requested_path="$2"
echo status=complete
`;

function trial(t, fault = 'ok') {
  const root = mkdtempSync(join(tmpdir(), 'smoke-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, 'bin');
  const temp = join(root, 'temp');
  for (const dir of [bin, temp, join(root, 'remote')]) mkdirSync(dir);
  writeFileSync(join(root, fault), '');
  // No system SSH, OpenTofu or adapter on the test PATH.
  for (const name of ['cat', 'head', 'sleep', 'touch', 'rm', 'chmod', 'sed', 'ln', 'mv']) {
    const source = ['/bin/', '/usr/bin/'].map(prefix => prefix + name).find(existsSync);
    symlinkSync(source, join(bin, name));
  }
  function stub(name, body) {
    writeFileSync(join(bin, name), '#!/bin/sh\nset -eu\n' + body, { mode: 0o700 });
  }
  stub('ssh-keygen', `
    test -z "\${DIGITALOCEAN_TOKEN:-}"
    # Provisioning starts after local loopback. Replacing the downloaded
    # executable now must not affect the live host or join commands.
    if test -e "$HOME/booting"; then
      mv "$HOME/local/sessionctl-fast-adapter" "$HOME/replaced"
      echo 'exit 1' > "$HOME/local/sessionctl-fast-adapter"
    fi
    echo secret-login-fixture > "$9"
    echo stub > "$9.pub"
  `);
  stub('tofu', `
    case "$1" in
      apply|destroy) test "$DIGITALOCEAN_TOKEN" = fake-token ;;
      *) test -z "\${DIGITALOCEAN_TOKEN:-}" ;;
    esac
    test -f main.tf && test -f .terraform.lock.hcl && test -f run.auto.tfvars.json
    echo "$1" >> "$HOME/actions"
    case "$1" in
      apply)
        sed -n 's/.*"boot_marker":"\\([a-f0-9]*\\)".*/\\1/p' run.auto.tfvars.json > "$HOME/marker"
        test ! -e "$HOME/apply-fail" ;;
      output) echo 192.0.2.2 ;;
      destroy) test ! -e "$HOME/destroy-fail" ;;
    esac
  `);
  stub('ssh', `
    test -z "\${DIGITALOCEAN_TOKEN:-}"
    for command do
      case "$command" in UserKnownHostsFile=*) pins=\${command#*=} ;; esac
    done
    case "$*" in
      *StrictHostKeyChecking=accept-new*smoke@192.0.2.2*)
        test "$command" = 'umask 077; cat /run/session-smoke-ready'
        if test -e "$HOME/booting"; then rm "$HOME/booting"; exit 255; fi
        if test ! -e "$HOME/no-pin"; then echo pinned > "$pins"; fi
        if test -e "$HOME/key"; then echo wrong; else cat "$HOME/marker"; fi
        exit 0 ;;
      *StrictHostKeyChecking=yes*smoke@192.0.2.2*) test -s "$pins" ;;
      *) exit 1 ;;
    esac
    cd "$HOME/remote"
    exec /bin/sh -c "$command"
  `);
  stub('timeout', 'shift; exec "$@"');
  const hash = createHash('sha256').update(adapter).digest('hex');
  stub('sha256sum', 'echo "' + hash + '  ./adapter"');
  function pkg(side, platform, revision) {
    const dir = join(root, side);
    mkdirSync(dir);
    const binary = join(dir, 'sessionctl-fast-adapter');
    if (side === 'linux' && fault === 'linked-binary') symlinkSync(join(root, 'local/sessionctl-fast-adapter'), binary);
    else writeFileSync(binary, adapter, { mode: 0o700 });
    const build = join(dir, 'BUILD.txt');
    if (side === 'local' && fault === 'linked-metadata') symlinkSync(join(root, 'linked-metadata'), build);
    else writeFileSync(build, platform + '\n' + revision.repeat(40) + '\n');
    writeFileSync(join(dir, 'SHA256SUMS'), hash + '  sessionctl-fast-adapter\n');
    return dir;
  }
  const local = pkg('local', (process.platform === 'darwin' ? 'macos-' : 'linux-') + process.arch, 'a');
  const remote = pkg('linux', 'linux-x64', fault === 'revision' ? 'b' : 'a');
  const alias = join(root, 'checkout-alias');
  if (fault === 'checkout') symlinkSync(process.cwd(), alias);
  const result = spawnSync(process.execPath, [resolve('scripts/fast-droplet.mjs'), '--live', '192.0.2.1', local, remote], {
    env: { PATH: bin, HOME: root, TMPDIR: fault === 'checkout' ? alias : temp, DIGITALOCEAN_TOKEN: 'fake-token' },
    timeout: 25000, encoding: 'utf8', input: '',
  });
  assert.ifError(result.error);
  const output = result.stdout + result.stderr;
  assert.doesNotMatch(output, /secret-|fake-token|192\.0\.2\./);
  assert.ok(!output.includes(root));
  assert.equal(result.status, ['ok', 'booting'].includes(fault) ? 0 : 1, output);
  if (fault === 'booting') assert.ok(existsSync(join(root, 'replaced')));
  if (existsSync(join(root, 'marker'))) {
    const marker = readFileSync(join(root, 'marker'), 'utf8').trim();
    assert.match(marker, /^[a-f0-9]{64}$/);
    assert.ok(!output.includes(marker));
  }
  if (['key', 'no-pin'].includes(fault)) assert.ok(!existsSync(join(root, 'remote/adapter')));
  const actions = join(root, 'actions');
  assert.equal(existsSync(actions) ? readFileSync(actions, 'utf8') : '', {
    revision: '', checkout: '', 'linked-binary': '', 'linked-metadata': '', 'apply-fail': 'init\napply\ndestroy\n',
  }[fault] ?? 'init\napply\noutput\ndestroy\n', output);
  assert.equal(readdirSync(temp).length, fault === 'destroy-fail' ? 1 : 0);
  if (fault === 'destroy-fail') {
    const state = join(temp, readdirSync(temp)[0]);
    assert.doesNotMatch(readFileSync(join(state, 'run.auto.tfvars.json'), 'utf8'), /fake-token|secret-login-fixture/);
    assert.ok(!existsSync(join(state, 'key')));
  }
  assert.deepEqual(readdirSync(join(root, 'remote')).filter(file => file !== 'adapter'), []);
  return output;
}

const options = { skip: !['linux', 'darwin'].includes(process.platform) };
test('both roles and policies use the verified copy even after the download is replaced', options, t => {
  const report = trial(t, 'booting');
  for (const host of ['local', 'droplet']) {
    for (const mode of ['auto', 'relay-only']) {
      assert.ok(report.includes(`host=${host} mode=${mode} host_path=relay join_path=relay->relay status=pass`));
    }
  }
});
for (const [fault, stage] of Object.entries({
  'linked-binary': 'binary', 'linked-metadata': 'package metadata',
  checkout: 'temporary directory inside checkout',
  'public-file': 'local authority', 'linked-file': 'local authority',
  revision: 'mixed revisions', key: 'Droplet identity', 'no-pin': 'Droplet identity', oversize: 'local authority',
  'remote-oversize': 'remote authority', 'join-fail': 'droplet join', 'apply-fail': 'tofu apply',
  'destroy-fail': 'destroy',
})) {
  test('stop and clean up on ' + fault, options, t => assert.ok(trial(t, fault).includes('Smoke failed at ' + stage)));
}

test('require both snapshots, byte identity and a consistent relay policy', () => {
  const report = [
    'mode=fast-adapter-join', 'profile=fast-v1', 'requested_path=relay-only',
    'path_observation=initial', 'selected_path=relay', 'direct_available=false',
    'path_observation=final', 'selected_path=relay', 'direct_available=false',
    'contract=connected-delivery-v1', 'byte_identity=pass', 'status=complete',
  ].join('\n');
  const parse = text => evidence(text, 'join', 'relay-only');
  assert.equal(parse(report), 'relay->relay');
  for (const field of ['byte_identity=pass', 'direct_available=false', 'selected_path=relay',
    'path_observation=final', 'contract=connected-delivery-v1', 'status=complete']) {
    assert.throws(() => parse(report.replace(field, '')), /join evidence/);
  }
  assert.throws(() => parse(report.replace('false', 'true')), /join evidence/);
  assert.throws(() => parse(report.replace('path=relay\n', 'path=direct\n')), /join evidence/);
});
