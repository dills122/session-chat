"""Internal Unix bridge. The Node runner supplies a private cwd and pinned SSH options."""

import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile

from chat_driver import LIMIT, Terminal, read_invitation, run_pair


def require(condition):
    if not condition:
        raise ValueError("chat smoke")


def interrupt(*_):
    raise InterruptedError()


def exercise(side, options):
    require(side in ("local", "droplet"))
    os.umask(0o077)
    signal.signal(signal.SIGALRM, interrupt)
    signal.signal(signal.SIGTERM, interrupt)

    def ssh(command, data=b"", limit=0):
        # Binary handoffs never cross either terminal. Bound the read even if
        # SSH produces unexpected output. Never echo stdout or stderr.
        with subprocess.Popen(["ssh", "-T", *options, "umask 077; " + command],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as child:
            signal.alarm(25)
            try:
                child.stdin.write(data)
                child.stdin.close()
                result = child.stdout.read(limit + 1)
                require(len(result) <= limit and child.wait() == 0)
                return result
            finally:
                signal.alarm(0)
                child.kill()

    # Keep both clients' process roots separate from the private SSH files.
    local = str(Path.cwd() / "sessionctl-chat")
    remote = ["ssh", "-tt", "-e", "none", *options,
              'umask 077; cd chat-run && export TMPDIR="$PWD" && exec timeout 350 ../adapter']
    with tempfile.TemporaryDirectory(dir=os.getcwd()) as scratch:
        download = Path(scratch) / "guest.v2"
        base = ssh("mkdir chat-run && cd chat-run && pwd", limit=4096).decode().rstrip("\n")
        try:
            require(re.fullmatch(r"/[A-Za-z0-9_./-]+/chat-run", base) and ".." not in base.split("/"))

            def transfer(source):
                host_root = scratch if side == "local" else base
                pattern = re.escape(host_root) + r"/session-chat-l1-[0-9a-f]{32}/direct/invitation\.v2"
                require(re.fullmatch(pattern, source))
                if side == "local":
                    path = Path(source)
                    require(not path.parent.is_symlink() and not path.parent.parent.is_symlink())
                    meta = path.lstat()
                    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
                            and not meta.st_mode & 0o077)
                    ssh("cd chat-run && set -C && cat > guest.v2", read_invitation(source))
                    return base + "/guest.v2"
                # No path supplied by the host is ever interpolated into a command.
                payload = ssh('cd chat-run && set -- session-chat-l1-*/direct/invitation.v2 && '
                              'test "$#" = 1 && test ! -L "${1%%/*}" && test ! -L "${1%/*}" && '
                              'test -f "$1" && test ! -L "$1" && '
                              'printf "%s\\n" "$PWD/$1" && head -c 65537 "$1"', limit=4096 + 1 + LIMIT)
                name, _, data = payload.partition(b"\n")
                require(name.decode() == source and 0 < len(data) <= LIMIT)
                with download.open("xb") as output:
                    output.write(data)
                return str(download)

            host, guest = ([local], remote) if side == "local" else (remote, [local])
            with Terminal(host, scratch) as first, Terminal(guest, scratch) as second:
                run_pair(first, second, transfer)
        finally:
            # rmdir fails if either client left a session root or invitation.
            ssh("rm -f -- chat-run/guest.v2 && rmdir chat-run")
        download.unlink(missing_ok=True)
        require(not any(Path(scratch).iterdir()))


if __name__ == "__main__":
    try:
        exercise(sys.argv[1], sys.argv[2:])
    except (Exception, KeyboardInterrupt):
        sys.exit(1)
    print("chat=pass")
