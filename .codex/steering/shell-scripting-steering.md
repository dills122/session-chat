# Shell scripts

Follow [AGENTS.md](../../AGENTS.md). Prefer portable repository tooling.
Validate inputs and resolved paths, quote arguments and use argument arrays.
Never evaluate input as shell code. Verify downloads before execution.

Use least privilege and private temporary directories. Keep secrets out of
arguments, tracing, filenames and output. Propagate failures, bound retries
and clean up only resources created by this run, including on interruption.
Test destructive paths with disposable fixtures.
