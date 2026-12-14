import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync, copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const platform = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform];
const target = `${platform}-${process.arch}`;
const packages = [
  ['sessionctl-chat', 'terminal-package', 'TERMINAL_BUILD.md', '--help'],
  ['sessionctl-fast-adapter', 'fast-adapter-package', 'FAST_HANDOFF.md', 'loopback'],
];

function smokeTest(binary, command, run) {
  // Keep any runtime files out of the upload and the checkout.
  const cwd = mkdtempSync(join(tmpdir(), 'sessionctl-smoke-'));
  try {
    const { status, stdout, stderr } = run(binary, [command], { cwd, encoding: 'utf8', timeout: 30000 });
    if (command === '--help') {
      // The original client prints usage and returns 2. Newer builds return 0.
      if ([0, 2].includes(status) && `${stdout}${stderr}`.includes('sessionctl-chat')) return;
      throw new Error('Packaged client failed the offline usage check');
    }
    const report = (stdout ?? '').replaceAll('\r\n', '\n');
    if (status !== 0 || !report.startsWith('network=loopback\n') ||
        !report.includes('\nmode=fast-adapter-host\nstatus=complete\n') ||
        !report.includes('\npath_observation=final\nselected_path=direct\n') ||
        !report.includes('\nmode=fast-adapter-join\n') ||
        !report.includes('\nbyte_identity=pass\nstatus=complete\n') ||
        report.split('\n').filter(line => line === 'status=complete').length !== 2) {
      throw new Error('Packaged Fast adapter failed the loopback check');
    }
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

export function packageTerminals(root, revision, run = spawnSync) {
  let summary = `**${target}** · \`${revision}\`\n\n`;
  for (const [program, directory, guide, command] of packages) {
    const name = process.platform === 'win32' ? `${program}.exe` : program;
    const source = join(root, 'target', 'release', name);
    const output = join(root, 'target', directory);
    if (!lstatSync(source).isFile()) throw new Error('Expected a regular terminal executable');

    // Require fresh directories. Never package the build tree or a user's session files.
    mkdirSync(output);
    const binary = join(output, name);
    copyFileSync(source, binary);
    copyFileSync(join(root, 'LICENSE'), join(output, 'LICENSE'));
    copyFileSync(join(root, 'apps/sessionctl', guide), join(output, 'README.md'));
    writeFileSync(join(output, 'BUILD.txt'), `${target}\n${revision}\n`);
    smokeTest(binary, command, run);

    const digest = createHash('sha256').update(readFileSync(binary)).digest('hex');
    writeFileSync(join(output, 'SHA256SUMS'), `${digest}  ${name}\n`);
    summary += `${name} SHA-256 \`${digest}\`\n\n`;
  }
  return summary;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!platform || (process.argv[2] && process.argv[2] !== target)) {
    throw new Error('Unexpected terminal build platform');
  }
  const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const summary = packageTerminals(process.cwd(), revision);
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
}
