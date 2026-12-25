# Terminal handoff and Fast adapter checks

Use the same revision on both computers. The Fast adapter ZIP tests delivery
and path selection. For an interactive conversation, download the separate
`sessionctl-chat` ZIP. The two tools below accept different files even though
both use the .v2 suffix.

| Goal | Program | File to transfer |
| --- | --- | --- |
| Test delivery, retries and path selection | `sessionctl-fast-adapter` | The host's test mailbox authority |
| Run the scripted MLS exchange (source build only) | `sessionctl-net` | The host's `direct/invitation.v2`, plus its public endpoint ID |

## 1. Get the Fast adapter and test locally

### Download a test build

For [RC10](https://github.com/dills122/session-chat/releases/tag/v0.1.0-rc.10), use
the [build summary](https://github.com/dills122/session-chat/actions/runs/51808314951) for verification.
For other builds open **Actions → Terminal builds**. Choose the same successful run for a trusted
revision on both computers. Pull requests can contain unreviewed code. Download
and extract `sessionctl-fast-adapter-<platform>-<revision>.zip` for each computer.
Open a terminal in the extracted folder. No Rust or Node installation is needed.

For RC10, check that the revision in `BUILD.txt` starts with `4ee0684`.
Use the RC10 release checksums even if the bundled guide links to RC9.
Compare the executable’s SHA-256 with the **Fast adapter** value for
your platform on the release page or in the run summary. The included
`SHA256SUMS` also helps detect accidental damage.

| Platform | Display SHA-256 |
| --- | --- |
| Windows PowerShell (`windows-x64`) | `Get-FileHash .\sessionctl-fast-adapter.exe -Algorithm SHA256` |
| Apple silicon (`macos-arm64`) | `shasum -a 256 sessionctl-fast-adapter` |
| Linux (`linux-x64`) | `sha256sum sessionctl-fast-adapter` |

Stop on a mismatch. These builds are unsigned and unnotarized. Keep security
protections enabled. If the OS blocks the download, build from reviewed source.
After verification on macOS and Linux, run `chmod +x ./sessionctl-fast-adapter`.

### Alternatively, build from source

Run from the repository root. Fetching dependencies needs internet access.

```sh
git rev-parse HEAD
cargo fetch --locked
cargo build -p sessionctl --bins --locked --offline
cd target/debug
```

### Local check for either installation

Run in the folder containing the executable before starting a timed host.

| macOS or Linux | Windows PowerShell |
| --- | --- |
| `./sessionctl-fast-adapter loopback` | `.\sessionctl-fast-adapter.exe loopback` |

Expect `network=loopback`, a direct path, `byte_identity=pass` and two
`status=complete` lines. Both roles run in the same process. Stop here for
a local check. Cargo's `--offline` only governs Cargo. The host and join
commands below use public Iroh N0 services and can expose addresses and timing.

## 2. Test the Fast adapter on two computers

Stay in the executable folder. Pick either computer as host. Start with `auto`.
For the second run set `mode` to `relay-only` on **both** machines and use a
fresh file.
Use a trusted local directory on a filesystem that supports hard links.

| Step | macOS or Linux | Windows PowerShell |
| --- | --- | --- |
| Set mode on both | `mode=auto` | `$mode = "auto"` |
| Start only on the host | `./sessionctl-fast-adapter host "$mode" "$HOME/fast-$mode.v2"` | `.\sessionctl-fast-adapter.exe host $mode "$env:LOCALAPPDATA\fast-$mode.v2"` |

After `authority_handoff=ready`, transfer only the new `fast-auto.v2` or
`fast-relay-only.v2` to the joiner's Downloads folder through a trusted,
authenticated end-to-end encrypted channel. The file grants deposit, read
and acknowledgement rights. Never post it in a ticket, chat log or public
link. The host allows **five minutes** for the run, even though the mailbox
expires after ten. The authority already contains the endpoint.

On the **joiner**, run the block matching its OS. If the download was renamed,
supply its actual absolute path. Check that it belongs to this run.

### macOS or Linux

```sh
copy="$HOME/fast-import-$mode-$$.v2"
./sessionctl-fast-adapter import "$mode" "$HOME/Downloads/fast-$mode.v2" "$copy" &&
  ./sessionctl-fast-adapter join "$mode" "$copy"
```

### Windows PowerShell

```powershell
$copy = "$env:LOCALAPPDATA\fast-import-$(New-Guid).v2"
.\sessionctl-fast-adapter.exe import $mode "$env:USERPROFILE\Downloads\fast-$mode.v2" $copy
if ($LASTEXITCODE -eq 0) {
    .\sessionctl-fast-adapter.exe join $mode $copy
}
```

### What counts as a pass

Both sides must finish with `status=complete`. The joiner must also report
`contract=connected-delivery-v1` and `byte_identity=pass`. Record both commit
hashes, OS families, host and join roles, requested mode and the initial and
final joiner path observations. Keep endpoint IDs, local paths, addresses and
the handoff itself out of the report.

- In `auto`, record what the joiner observed. A relay at both snapshots leaves
  direct-path evidence open. A change between snapshots does not identify
  which path carried every operation.
- In `relay-only`, require `selected_path=relay` and `direct_available=false`
  at both snapshots. Stop on a mismatch. Never switch modes during a run.
- Repeat with roles reversed and across separate networks. Record network
  changes, offline peers and outages separately. Normal completion alone cannot
  establish NAT traversal, recovery or the packet-capture claims in the
  source repository’s `docs/evidence/transport-iroh-fast.md`.

## 3. Import a scripted chat invitation instead (source build only)

The Fast adapter ZIP does not include `sessionctl-net`. Return to the repository
root for this section. For the membership test, follow the scripted host
instructions in `apps/sessionctl/README.md` and transfer the invitation
separately. Replace HOST_ENDPOINT_ID below with
the **public** endpoint value for that same host. The host automatically
approves a valid request. Anyone holding the invitation can race to join.

```sh
copy="$HOME/invitation-import-$$.v2"
./target/debug/sessionctl-net import "$HOME/Downloads/invitation.v2" "$copy" &&
  ./target/debug/sessionctl-net join HOST_ENDPOINT_ID "$copy" "$HOME/session-chat-join-$$"
```

```powershell
$copy = "$env:LOCALAPPDATA\invitation-import-$(New-Guid).v2"
.\target\debug\sessionctl-net.exe import "$env:USERPROFILE\Downloads\invitation.v2" $copy
if ($LASTEXITCODE -eq 0) {
    .\target\debug\sessionctl-net.exe join HOST_ENDPOINT_ID $copy "$env:LOCALAPPDATA\session-chat-join-$(New-Guid)"
}
```

## File handling and retries

- Import runs locally and leaves the download intact. It refuses relative
  paths, symlinks, special files and existing destinations. It publishes the
  checked bytes with owner-only creation permissions on Unix or a protected
  Owner Rights/System DACL on Windows. Windows joins check this DACL again.
- Run import in a terminal with permission to read the file. If macOS blocks
  Downloads, use Finder to move the file to a private folder the terminal can
  read and give import that absolute path. The command cannot grant access.
- Import checks the Fast authority's live expiry and mode. For chat it verifies
  the signature and scripted time interval. It cannot tell which host is live.
  If the timer expires, restart the host and transfer a fresh file.
- After each run remove the original download, the imported copy and sent
  attachment where possible. Import cannot revoke earlier access or erase
  backups. Choose a fresh destination on retry, including when reusing a shell.
