# JavaScript and TypeScript

Follow [AGENTS.md](../../AGENTS.md). Use pinned Node, ESM and built-ins
for retained scripts and the invitation spike. The [Astro site](../../Readme.md#project-site)
has its own locked npm graph. Regenerate its copy dump after content changes.

Keep TypeScript strict. Validate external data, keys and paths at runtime.
Prevent prototype pollution from untrusted keys. Escape output for its
destination. Never evaluate input or build shell commands from it. Keep
credentials out of client bundles, errors and logs. Bound I/O and child
processes, propagate failures and release resources on cancellation.
