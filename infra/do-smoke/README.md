# Chat and Fast adapter on a disposable Droplet

**[RC9 passed all six standard Mac/Linux runs](../../docs/evidence/rc9-mac-droplet.md).**
Each side hosted menu chat and the Fast adapter in both routing modes.
The [two extra conversations](../../docs/evidence/rc9-mac-droplet.md#extra-rc9-conversations)
used a temporary extension. See [release status](../../docs/ROADMAP_V2.md#terminal-and-release-status)
for the current build. The standard runs do not exercise `/show`, `/new`,
`/invite`, direct `open`, `/verify` or oversized messages.

## Offline

Run from the repository root with the pinned Node version and Python 3.10+. The first command
substitutes local processes for OpenTofu, SSH and both public peers. The
second runs the real adapter on loopback with a local build.

```sh
node --test scripts/fast-droplet.test.mjs
node scripts/fast-droplet.mjs --loopback target/release/sessionctl-fast-adapter
```

## Live trial

**This incurs charges and uses public Iroh N0 services.** Peers, relays
and discovery services may see addresses, endpoint IDs, timing and volume.
The Droplet operator can access test mailbox rights and plaintext fixtures.
Use an isolated test account and trusted workstation. Keep credentials,
handoffs, console output and private state out of shared logs.

1. On macOS or Linux install OpenTofu 1.6+, OpenSSH and the pinned Node.
   Extract the local and Linux x64 Fast adapter packages from one trusted
   build. [Verify both hashes independently](../../apps/sessionctl/FAST_HANDOFF.md#download-a-test-build)
   against the workflow summary and make the local executable runnable.
   The runner checks package consistency. Bundled checksums alone cannot
   establish provenance.
2. Set [DIGITALOCEAN_TOKEN](https://docs.digitalocean.com/reference/terraform/reference/)
   through your secret manager for Droplet and firewall lifecycle.
   The runner passes the token only to OpenTofu apply and destroy.
   Set `OPERATOR_IPV4` to your public IPv4 address and the two package
   variables below to extracted directories. Keep the packages in a
   trusted location for the entire run. Use a private terminal and
   a system temporary directory outside this checkout.

   ```sh
   node scripts/fast-droplet.mjs --live "$OPERATOR_IPV4" "$LOCAL_PACKAGE" "$LINUX_PACKAGE"
   ```

3. After local loopback the runner provisions one Ubuntu x64
   `s-1vcpu-1gb` in `nyc3` and a firewall allowing inbound SSH from
   that address. Cloud-init installs the fresh login public key for the
   unprivileged smoke user. No key is registered on the shared account.
   No console input is required.
4. The runner checks the uploaded binary, runs remote loopback and switches
   hosts for each mode. Each run transfers one fresh authority over SSH and
   calls the joiner's import command. Both exits, status lines, byte identity,
   delivery contract and path observations must pass. In relay-only every
   snapshot must show relay with direct unavailable. A relay result in auto
   leaves direct connectivity unproven. The firewall limits inbound traffic.
   Treat this as a smoke test, with NAT, outage and capture work still open.

### Interactive chat instead of the Fast adapter

Use two verified RC6 or later **sessionctl-chat** packages from the same
build, one for the workstation and one for Linux x64. Run the following
command with the same token and IP setup above. Each invocation provisions
its own billable Droplet and uses public N0. Only the workstation needs Python.

```sh
node scripts/fast-droplet.mjs --live-chat "$OPERATOR_IPV4" "$LOCAL_CHAT_PACKAGE" "$LINUX_CHAT_PACKAGE"
```

Before provisioning, the [terminal driver](../../scripts/CHAT_DRIVER.md)
opens the local menu, checks invalid input and cancels. After the automated
host check it drives both terminals, first hosting locally and then on the
Droplet. Each round copies a fresh invitation over pinned SSH, selects
**Import and join**, compares the two codes before typing `/approve`, checks
`/status`, sends fixture text both ways, then checks guest quit, both exits
and removal of private session directories. Expect `chat host=local status=pass`
and `chat host=droplet status=pass`.

Use only disposable fixtures. The driver controls both terminals and the
Droplet operator can access invitations and test messages. This exercises
the approval prompt without validating human trust decisions or Explorer.
CI uses synthetic chat terminals and local substitutes for SSH and OpenTofu.

## Automated host check

The runner waits up to 150 seconds for SSH and cloud-init. Only a read-only
probe can accept a new Ed25519 host key in the run's own known-hosts file.
The host must return the random marker provisioned through DigitalOcean
before the runner sends a binary, invitation or mailbox file. All later connections
require the pinned key. This trusts the cloud account, user data, metadata
service and private OpenTofu state. The marker is disposable. Keep the API
token, private login key and mailbox files out of cloud-init.

## Teardown

Wait for the command to exit, including after Ctrl-C. It attempts destruction
even after partial creation or a failed check. Verify the named Droplet
and firewall are gone if the run is interrupted. There is no external expiry
watchdog. A crash, lost connection or failed destroy can leave billable
resources. If teardown fails, the command exits nonzero and prints the
recovery folder name under the system temporary directory. Treat the
[local state](https://opentofu.org/docs/language/state/sensitive-data/)
as sensitive. It includes the boot marker and infrastructure metadata.
Keep that directory private. Inspect it and use `tofu destroy` there with
the same account. Check for resources missing from state. Remove the
directory after confirming deletion.

Record only the date, revision, platforms, roles, modes, observed paths and
failure stage or outcome. The CI job runs only the offline simulation.
