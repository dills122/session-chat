import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

import { packageTerminals } from './package-terminal.mjs';

const extension = process.platform === 'win32' ? '.exe' : '';
const packages = [
  ['terminal-package', 'sessionctl-chat' + extension, 'TERMINAL_BUILD.md', '--help'],
  ['fast-adapter-package', 'sessionctl-fast-adapter' + extension, 'FAST_HANDOFF.md', 'loopback'],
];
const report = [
  'network=loopback', 'mode=fast-adapter-host', 'status=complete',
  'path_observation=final', 'selected_path=direct',
  'mode=fast-adapter-join', 'byte_identity=pass', 'status=complete', '',
].join('\r\n');

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'terminal-packaging-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, 'target/release'), { recursive: true });
  mkdirSync(join(root, 'apps/sessionctl'), { recursive: true });
  writeFileSync(join(root, 'LICENSE'), 'test license');
  writeFileSync(join(root, 'target/release/unrelated.v2'), 'exclude me');
  for (const [, name, guide] of packages) {
    writeFileSync(join(root, 'target/release', name), name);
    writeFileSync(join(root, 'apps/sessionctl', guide), guide);
  }
  return root;
}

test('stages separate, checksummed packages and runs each staged executable in isolation', t => {
  const root = fixture(t);
  const checked = [];
  const summary = packageTerminals(root, 'revision', (binary, args, { cwd }) => {
    assert.deepEqual(readdirSync(cwd), []);
    writeFileSync(join(cwd, 'runtime-file'), 'exclude me too');
    checked.push([binary, args]);
    return args[0] === '--help'
      ? { status: 2, stderr: 'usage: sessionctl-chat' }
      : { status: 0, stdout: report };
  });
  for (const [directory, name, guide, command] of packages) {
    const output = join(root, 'target', directory);
    const read = file => readFileSync(join(output, file), 'utf8');
    assert.deepEqual(checked.shift(), [join(output, name), [command]]);
    assert.deepEqual(readdirSync(output).sort(), ['BUILD.txt', 'LICENSE', 'README.md', 'SHA256SUMS', name]);
    assert.equal(read(name), name);
    assert.equal(read('LICENSE'), 'test license');
    assert.equal(read('README.md'), guide);
    assert.match(read('BUILD.txt'), /-\w+\nrevision\n$/);
    const digest = createHash('sha256').update(name).digest('hex');
    assert.equal(read('SHA256SUMS'), `${digest}  ${name}\n`);
    assert.ok(summary.includes(digest));
  }
  assert.equal(checked.length, 0);
  assert.throws(() => packageTerminals(root, 'revision'), { code: 'EEXIST' });
});

test('fails closed on unsuccessful or incomplete adapter evidence', t => {
  for (const result of [
    { status: 1, stdout: report },
    { status: 0, stdout: report.replace('loopback', 'public') },
    { status: 0, stdout: report.replace('direct', 'relay') },
    { status: 0, stdout: report.replace('byte_identity=pass', 'byte_identity=fail') },
    { status: 0, stdout: report.replace('status=complete', 'status=failed') },
    { status: 0, stdout: report + 'status=complete\n' },
  ]) {
    const root = fixture(t);
    assert.throws(() => packageTerminals(root, 'revision', (_, [command]) =>
      command === '--help' ? { status: 0, stdout: 'sessionctl-chat' } : result), /loopback check/);
    assert.equal(existsSync(join(root, 'target/fast-adapter-package/SHA256SUMS')), false);
  }
});
