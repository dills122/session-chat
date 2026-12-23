# Fast adapter on a disposable Droplet

**Prototype.** Local simulation covers both host directions in `auto` and
`relay-only`. A live Mac/Linux run is still pending. This exercises the
[Fast adapter](../../apps/sessionctl/FAST_HANDOFF.md) with disposable fixtures.
Keep the [Windows/Mac checks](../../docs/releases/v0.1.0-rc.5.md) for chat,
human approval, Explorer cleanup and cross-platform delivery.

## Offline

Run from the repository root with the pinned Node version. The first command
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
   through your secret manager for Droplet, SSH key and firewall lifecycle.
   Set `OPERATOR_IPV4` to your public IPv4 address and the two package
   variables below to extracted directories. Use a private terminal.

   ```sh
   node scripts/fast-droplet.mjs --live "$OPERATOR_IPV4" "$LOCAL_PACKAGE" "$LINUX_PACKAGE"
   ```

3. After local loopback, the runner provisions one Ubuntu x64
   `s-1vcpu-1gb` in `nyc3`, a per-run SSH key and a firewall allowing
   inbound SSH from that address. It uses fresh temporary OpenTofu state
   independent of Reef. Open the named Droplet's
   [web console](https://docs.digitalocean.com/products/droplets/how-to/connect-with-console/).
   Wait for cloud-init to finish. Run `cat /etc/ssh/ssh_host_ed25519_key.pub`
   there and paste the public line at the local prompt within five minutes.
   Stop on a mismatch. SSH pins that key before uploading anything.
4. The runner checks the uploaded binary, runs remote loopback and switches
   hosts for each mode. Each run transfers one fresh authority over SSH and
   calls the joiner's import command. Both exits, status lines, byte identity,
   delivery contract and path observations must pass. In relay-only every
   snapshot must show relay with direct unavailable. A relay result in auto
   leaves direct connectivity unproven. The firewall limits inbound traffic.
   Treat this as a smoke test, with NAT, outage and capture work still open.

## Teardown

Wait for the command to exit, including after Ctrl-C. It attempts destruction
even after partial creation or a failed check. Verify the named Droplet,
firewall and SSH key are gone in DigitalOcean. There is no external expiry
watchdog. A crash, lost connection or failed destroy can leave billable
resources. If teardown fails, the command exits nonzero and prints a private
recovery directory. Inspect that state, then use `tofu destroy` there with
the same account. Check for resources missing from state. Remove the private
directory after confirming deletion.

Record only the date, revision, platforms, roles, modes, observed paths and
failure stage or outcome. The CI job runs only the offline simulation.
