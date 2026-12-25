import { execFileSync } from 'node:child_process';
import { plan, targets } from './targets.mjs';

const git = (...args) => execFileSync('git', args, { encoding: 'utf8' });
const base = process.env.BASE_SHA;
let runs;
if (process.env.GITHUB_EVENT_NAME === 'pull_request') {
  if (!/^[0-9a-f]{40}$/.test(base)) throw new Error('missing PR base');
  const changed = git('diff', '--no-renames', '--name-only', '-z', base, 'HEAD').split('\0');
  runs = plan(changed, name => git('ls-tree', '--name-only', base, '--', `fuzz/fuzz_targets/${name}.rs`).length > 0);
} else {
  runs = plan();
}
for (const [name, mode] of runs) {
  if (process.argv[2] === '--prepare') {
    const { crate, test } = targets[name];
    execFileSync('cargo', ['test', '--locked', '-p', crate, '--test', test], { stdio: 'inherit' });
    continue;
  }
  console.log(`Discovery ${name} ${mode}`);
  execFileSync(process.execPath, ['fuzz/run.mjs', '--target', name, '--seed', '20261225', '--seconds', '30', mode],
    { stdio: 'inherit' });
}
