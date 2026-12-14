# Interactive terminal check on Windows and macOS

On 2026-12-13 the operator reported a successful conversation using
[RC3](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.3)
with a Windows host and a Mac guest. The guest joined, the participants
sent several messages and the guest quit on the Mac. Both sessions closed.

Windows also displayed “Location is not available” for the deleted session
folder at shutdown. RC3 showed the invitation inside that disposable tree.
The [Windows invitation folder change](../adr/0038-interactive-fast-terminal.md#windows-invitation-folder)
needs a separate manual check with Explorer left open.

This records the operator's observation. Exit codes, exact message counts,
network route and binary hashes were not captured during the run. The
reverse roles and Fast adapter conformance remain separate checks.
