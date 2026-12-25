# Shell scripts

Prefer portable tools. Validate inputs and resolved paths. Quote arguments
and use arrays. Never evaluate input. Verify downloads before execution.

Use least privilege, private temporary directories and exclusive file creation.
On exit or interruption, verify object identity and remove only resources this
run created. Keep secrets out of arguments, tracing, filenames and output.
Propagate failures, bound retries and test destructive paths on disposable fixtures.
