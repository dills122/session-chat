# Chat rejection and interruption

Use the [terminal driver setup](CHAT_DRIVER.md) and a verified `sessionctl-chat`
binary. The offline tests use simulated peers and need no credentials.

```sh
python3 -B -m unittest discover -s scripts -p 'test_chat_adverse.py'
```

To run two fresh pairs on one computer over public Iroh N0, supply the path
to the executable. Peers and public services may observe addresses, endpoint
IDs and timing. This uses no Droplet.

```sh
python3 -B scripts/chat_adverse.py --live ./sessionctl-chat
```

On Windows use `py -3.12 -B scripts/chat_adverse.py --live .\sessionctl-chat.exe`.

After confirming the comparison codes match, the driver tests two cases.

- **Reject** — The host types `/reject`. The guest must see the connection
  close before approval.
- **Withdraw** — The guest types `/quit` while approval is pending. Only
  after the guest reports cancellation and exits does the host decline the
  pending request.

Both peers must report the expected outcome without connecting. RC6 guests
exit with status 1. Clients with a repeating menu must return to it and
exit successfully on **Q**.
The driver checks invitation and temporary-file cleanup for each pair before
reporting `status=pass`. The first failure stops the run. Share only the
scenario name and result. These checks cover orderly interruption. They do
not simulate a crash or a network outage.
