import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, copyFileSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const platform = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform];
const target = `${platform}-${process.arch}`;
if (!platform || (process.argv[2] && process.argv[2] !== target)) {
  throw new Error('Unexpected terminal build platform');
}
const revision = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
const name = process.platform === 'win32' ? 'sessionctl-chat.exe' : 'sessionctl-chat';
const source = join('target', 'release', name);
const output = resolve('target', 'terminal-package');
if (!lstatSync(source).isFile()) throw new Error('Expected a regular terminal executable');

// Require a fresh directory. Never package the build tree or a user's session files.
mkdirSync(output);
const binary = join(output, name);
copyFileSync(source, binary);
copyFileSync('LICENSE', join(output, 'LICENSE'));
copyFileSync('apps/sessionctl/TERMINAL_BUILD.md', join(output, 'README.md'));
writeFileSync(join(output, 'BUILD.txt'), `${target}\n${revision}\n`);

// The original client prints usage and returns 2 for --help. Newer builds return 0.
const smoke = spawnSync(binary, ['--help'], { cwd: output, encoding: 'utf8', timeout: 15000 });
if (![0, 2].includes(smoke.status) || !`${smoke.stdout}${smoke.stderr}`.includes('sessionctl-chat')) {
  throw new Error('Packaged client failed the offline usage check');
}

const digest = createHash('sha256').update(readFileSync(binary)).digest('hex');
writeFileSync(join(output, 'SHA256SUMS'), `${digest}  ${name}\n`);
const summary = `**${target}** · \`${revision}\`\n\n${name} SHA-256 \`${digest}\`\n`;
console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
