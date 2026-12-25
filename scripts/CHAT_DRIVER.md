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
chooses Join, checks the retry prompt after invalid input and cancels.
If the client announces a repeating menu, the driver requires it to return
and sends **Q** before checking the exit status. RC6 exits directly.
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
With RC6 it pastes the host ID before the path. After sending the path,
it waits for the full offline review before sending `/join`. RC6–RC9 go
straight to comparison. Expect `chat_driver=live status=pass`.

The driver limits captured output to 64 KiB per terminal and prints only
fixed outcomes or failure stages. Keep handoffs and any crash residue
private. The run exercises the same-machine workflow. Human trust decisions,
Explorer behavior and separate networks still need other checks.

## Hosted Windows tests

Windows CI exercises the real chat menu in ConPTY without connecting to N0.
The packaging job repeats this with the staged Windows executable. For a
local Windows x64 check with Python 3.12, run these commands in PowerShell.

```powershell
py -3.12 -m pip install --only-binary=:all: --require-hashes --no-deps -r scripts/chat-windows-requirements.txt
py -3.12 -B scripts/chat_driver.py --check .\sessionctl-chat.exe
```

For an unattended live conversation, open **Actions → Terminal builds →
Run workflow**, choose a trusted revision containing this driver and enable
the Windows chat option. Only a manual run with this option starts two
clients on the same Windows runner over public N0. The job uses temporary
test files and needs no cloud token or second computer. It checks the
invitation file disappears and its Windows folder remains. It does not
open Explorer or test a Windows-to-Linux connection.
