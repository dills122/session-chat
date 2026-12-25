# Session Chat terminal test build

Use test messages only. This experimental client uses public Iroh N0 services.
Peers and infrastructure may observe addresses, timing and traffic volume.
Terminal scrollback can retain messages.

## Download and verify

1. For [RC10](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.10), choose
   `sessionctl-chat` and use its [build summary](https://github.com/dills122/session-chat/actions/runs/51808314951).
   For other revisions, choose one trusted **Terminal builds** Actions run
   for both computers. Pull requests can contain unreviewed code.
2. Download and extract the matching chat ZIP on each computer. Choose
   `windows-x64`, `macos-arm64` (Apple silicon) or `linux-x64`. Open a
   terminal in the extracted folder. No Rust or Node installation is needed.
3. Check the revision in `BUILD.txt` (RC10 starts with `4ee0684`). Compare
   the executable’s SHA-256 with the release checksums or Actions summary.
   The guides inside the RC10 ZIPs still link to RC9. Use the RC10 links above.

| Platform | Display SHA-256 |
| --- | --- |
| Windows PowerShell | `Get-FileHash .\sessionctl-chat.exe -Algorithm SHA256` |
| macOS | `shasum -a 256 sessionctl-chat` |
| Linux | `sha256sum sessionctl-chat` |

Stop if the hashes differ. The included `SHA256SUMS` helps detect accidental
damage. These builds have no publisher signature or notarization. Leave OS
security protections enabled. If the OS blocks the build, use a reviewed
source build instead.

## Try a conversation

On macOS and Linux, run `chmod +x ./sessionctl-chat` after verification.
Use an interactive terminal. Choose one host and one guest.

Run `.\sessionctl-chat.exe` in Windows PowerShell or `./sessionctl-chat` on
macOS or Linux. Choose **H** to host. The host waits up to five minutes.
In the menu, type `/show` to find the current file in your file manager.
The path and time left appear even if selection is unavailable. Use `/invite`
for the same details without contacting the file manager. Type `/new`
while waiting to retire the invitation and start a fresh session. Send
only the new file. A retired copy may still pass an offline check, but
it cannot join the replacement session. Once a request arrives, approve
or reject it before starting over.

On the guest, choose **J** and paste the full path to the downloaded
invitation. RC7–RC10 files include the signed host ID. With an RC6 file,
enter the host ID first. Windows **Copy as path** works with its quotes.
You have three attempts per ID or path. Type `/quit` to cancel.
The menu checks the file offline and makes a temporary private copy.
RC10 asks for confirmation. The sender remains unverified. Type `/join` to
connect only if you trust the sender. Press Enter to cancel without connecting
and keep your original download. RC6–RC9 menu clients connected after the check.

For older RC5 builds, follow the [RC5 checklist](https://github.com/dills122/session-chat/blob/v0.1.0-rc.8/docs/releases/v0.1.0-rc.5.md).

### Optional direct commands

RC10 can open a signed RC7–RC10 invitation directly. Use the
absolute path to the download in one of these commands.

- macOS or Linux — `./sessionctl-chat open "$HOME/Downloads/invitation.v2"`
- Windows PowerShell — `.\sessionctl-chat.exe open "$HOME\Downloads\invitation.v2"`

After offline verification, type `/join` to connect or press Enter to cancel.
The download stays yours to remove. Use **J** to avoid shell history.

The older `join` command requires a separate import.

| Step | macOS or Linux | Windows PowerShell |
| --- | --- | --- |
| Host starts | `./sessionctl-chat host` | `.\sessionctl-chat.exe host` |
| Guest imports | `./sessionctl-chat import "$HOME/Downloads/invitation.v2" "$HOME/guest.v2"` | `.\sessionctl-chat.exe import "$HOME\Downloads\invitation.v2" "$env:LOCALAPPDATA\guest.v2"` |
| Guest joins | `./sessionctl-chat join HOST_ID "$HOME/guest.v2"` | `.\sessionctl-chat.exe join HOST_ID "$env:LOCALAPPDATA\guest.v2"` |

### Compare and approve

The host shares the invitation file through an authenticated, confidential
channel within five minutes. Include the displayed ID for RC6 or the
`join` command. RC6 cannot read RC7–RC10 files. Windows hosts can open
`%TEMP%\Session Chat Invitations` in Explorer and copy the exact
`invitation-<id>.v2` file shown by the terminal. The host removes that file
and leaves the folder in place. On the guest, replace `invitation.v2` in
the example with the actual downloaded filename. For `import`, choose a
new destination. For `join`, replace `HOST_ID` with that ID.

While approval is pending, either person can type `/verify` to see the
same code again. The host also sees the time left. This does not restart
the clock. Compare the codes independently over a separate trusted channel.
If you cannot check, decline. A match alone cannot verify the guest’s
identity. If they match and you trust the guest, type **`/approve`**
on the **host only** within 60 seconds. You can leave off the code. Otherwise use
`/reject`. The guest waits for **Connected** or types `/quit` to cancel.

If approval fails, check the host terminal first. The host has already
verified the invitation proof when it shows the comparison code. It does
not reopen the transferred file for approval. A blank line or unknown command
lets you try again within the original 60 seconds. If you use the older
`/approve CODE` form, a wrong code declines the request. A guest disconnect message
alone cannot tell you why the connection ended. Retry with a fresh host,
invitation and import destination.

Type a line and press Enter to send. Use `/help` for commands, `/status`
to check the session or `/quit` to close it. If you see the idle warning,
send a message to keep chatting. Help and status stay local. The
30-minute limit still applies. Choose **H** or **J** to start again
from the menu or **Q** to exit. RC6 and direct commands exit after one session.

Keep messages within 1,024 UTF-8 bytes. Chat warns and drops a complete
line of 1,025 to 4,096 bytes locally. Longer lines end the session. On Mac,
if a paste blocks Enter before Chat receives the line, try **Ctrl+U** to
clear it and send a shorter message.

Remove downloaded, sent and imported invitation copies separately.
Use a fresh invitation for each new session.
