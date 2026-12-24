"""Exercise two negative approval paths using the packaged chat client."""

import sys

from chat_driver import Failure, run_local


def _closed(terminal, outcome, status, role):
    # Drain the terminal first so a crashed peer cannot look like a normal
    # rejection, and check for a late connection before accepting the result.
    code = terminal.wait(timeout=30)
    if terminal.connected:
        raise Failure(role + " unexpectedly connected")
    if code != (0 if terminal.repeats else status):
        raise Failure(role + " exit")
    terminal.expect(outcome, role + " outcome")


def _decline(host):
    host.send("/reject")
    _closed(host, r"Join declined\.", 0, "host")


def reject(host, guest):
    _decline(host)
    _closed(
        guest,
        r"Session ended \(connection closed before approval completed\. Check the host terminal\)\.",
        1, "guest",
    )


def withdraw(host, guest):
    guest.send("/quit")
    _closed(guest, r"Session ended \(join cancelled\)\.", 1, "guest")
    # Host approval waits for a local decision even after the guest leaves.
    _decline(host)


def main(args):
    if len(args) != 2 or args[0] != "--live":
        print("Usage: chat_adverse.py --live BINARY", file=sys.stderr)
        return 2
    print("Live Fast test. Public N0 services may observe addresses and timing.", flush=True)
    for name, scenario in (("reject", reject), ("withdraw", withdraw)):
        try:
            run_local(args[1], scenario=scenario)
        except Failure as error:
            print(f"scenario={name} status=fail stage={error}", file=sys.stderr)
            return 1
        except (Exception, KeyboardInterrupt):
            # Child output and OS errors may include private paths or invitations.
            print(f"scenario={name} status=fail", file=sys.stderr)
            return 1
        print(f"scenario={name} status=pass")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
