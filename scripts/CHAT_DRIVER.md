# Terminal chat acceptance checks

Use a trusted, verified RC6 or later `sessionctl-chat` binary. Run from the
repository root with Python 3.10+ and a private system temporary directory.
macOS and Linux use the standard library. Windows requires ConPTY and
`pywinpty` 3.1.2. Substitute the extracted executable's path in these commands.

## Offline

```sh
python3 -B -m unittest discover -s scripts -p test_chat_driver.py
python3 -B scripts/chat_driver.py --check ./sessionctl-chat
```

The first command uses synthetic fixtures. The second opens the real menu,
chooses Join, checks the retry prompt after an invalid ID and cancels.
Expect `chat_driver=check status=pass`. No public network is needed.

## Optional live check

```sh
python3 -B scripts/chat_driver.py --live ./sessionctl-chat
```

Two local processes use public Iroh N0 services, which can observe addresses,
timing and volume. Use only disposable tests. The driver controls both
terminals. It copies a fresh invitation, uses **Import and join**, compares
the codes before sending `/approve`, checks `/status` and both message
directions, then verifies guest quit, both exits and invitation cleanup.
Expect `chat_driver=live status=pass`.

The driver limits captured output to 64 KiB per terminal and prints only
fixed outcomes or failure stages. Keep handoffs and any crash residue
private. The run exercises the same-machine workflow. Human trust decisions,
Explorer behavior and separate networks still need other checks.
