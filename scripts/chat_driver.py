"""Drive trusted sessionctl-chat executables through real terminals."""
import errno
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time


class Failure(Exception):
    """Only use fixed stage labels here. Terminal output carries secrets."""


MENU = r"\[J\]\s*Import and join\s*\[Q\]\s*Quit\s*>"
JOIN = r"(?:(?P<legacy>Host ID)|Invitation file path or RC6 host ID) \(or /quit\) >"
REVIEW = (r"Invitation checked offline\. The sender is unverified\.\s+"
          r"Fast can expose addresses and timing to peers and N0 services\.\s+"
          r"If you trust the sender, type /join to connect\. Otherwise press Enter to cancel\.")
GUEST_CODE = r"Compare (?P<code>[0-9a-f]{12}) with your host separately\."
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
WINDOWS = os.name == "nt"
LIMIT = 65536


class Terminal:
    def __init__(self, argv, cwd):
        self.raw = bytearray()
        self.position = 0
        self.connected = False
        self.repeats = False
        self.eof = False
        env = {k: os.environ[k] for k in ("HOME", "PATH", "SYSTEMROOT", "USERPROFILE",
                                         "LOCALAPPDATA", "APPDATA") if k in os.environ}
        env.update(TEMP=cwd, TMP=cwd, TMPDIR=cwd, TERM="dumb")
        if WINDOWS:
            from winpty import Backend, PTY

            self.proc = PTY(512, 80, backend=Backend.ConPTY)
            block = "".join(f"{k}={v}\0" for k, v in sorted(env.items())) + "\0"
            args = " " + subprocess.list2cmdline(argv[1:]) if len(argv) > 1 else None
            self.proc.spawn(argv[0], cmdline=args, cwd=cwd, env=block)
        else:
            import fcntl
            import struct
            import termios

            self.fd, slave = os.openpty()
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 80, 512, 0, 0))
                self.proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=slave,
                                             stdout=slave, stderr=slave)
            except BaseException:
                os.close(self.fd)
                raise
            finally:
                os.close(slave)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        try:
            self.kill()
        finally:
            if not WINDOWS:
                os.close(self.fd)
            self.raw.clear()

    def kill(self):
        if WINDOWS:
            if self.proc.isalive():
                os.kill(self.proc.pid, signal.SIGTERM)
                self.wait(timeout=5)
        elif self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def send(self, line):
        if len(line.encode()) > 4096 or not line.isprintable():
            raise Failure("terminal input")
        if WINDOWS:
            self.proc.write(line + "\r")
        else:
            data = (line + "\n").encode()
            if os.write(self.fd, data) != len(data):
                raise Failure("terminal write")

    def _read(self, deadline, stage):
        if time.monotonic() >= deadline or self.eof:
            raise Failure(stage)
        if WINDOWS:
            try:
                data = self.proc.read(blocking=False).encode()
            except Exception:
                if not self.proc.iseof() and self.proc.isalive():
                    raise
                data = b""
            if not data and not self.proc.iseof() and self.proc.isalive():
                time.sleep(0.02)
                return
        else:
            if not select.select([self.fd], [], [], 0.1)[0]:
                return
            try:
                data = os.read(self.fd, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                data = b""
        self.eof = not data
        if len(self.raw) + len(data) > LIMIT:
            raise Failure("terminal output limit")
        self.raw.extend(data)
        text = self._text()
        self.connected |= "Connected. Type a message" in text
        self.repeats |= "Q exits the app." in text

    def _text(self):
        return ANSI.sub("", self.raw.decode("utf-8", "replace")).replace("\r", "")

    def expect(self, pattern, stage, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            found = re.compile(pattern).search(self._text(), self.position)
            if found:
                self.position = found.end()
                return found
            self._read(deadline, stage)

    def wait(self, timeout=10):
        deadline = time.monotonic() + timeout
        # RC6 exits after one session. Later clients must return to a
        # fresh menu before we ask them to exit. Keep self.position intact
        # for negative scenarios checking their exact outcome after exit.
        if self.repeats:
            while not re.compile(MENU).search(self._text(), self.position):
                self._read(deadline, "return to menu")
            self.send("Q")
        while not self.eof:
            self._read(deadline, "terminal exit")
        if not WINDOWS:
            return self.proc.wait(timeout=max(0, deadline - time.monotonic()))
        while self.proc.isalive():
            if time.monotonic() >= deadline:
                raise Failure("terminal exit")
            time.sleep(0.02)
        return self.proc.get_exitstatus()


def read_invitation(source):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if not WINDOWS:
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK
    named = os.lstat(source)
    if not stat.S_ISREG(named.st_mode):
        raise Failure("invitation file")
    with os.fdopen(os.open(source, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(named, opened) or not 0 < opened.st_size <= LIMIT:
            raise Failure("invitation file")
        data = stream.read(LIMIT + 1)
        if len(data) != opened.st_size:
            raise Failure("invitation size")
        return data


def happy_chat(host, guest):
    host.send("/approve")
    for peer in (host, guest):
        peer.expect(r"Connected\. Type a message", "connect")
        peer.send("/status")
        peer.expect(r"Connected · 2 members · \d+s remaining", "status")
    for sender, receiver, message in [(host, guest, "first fixture"), (guest, host, "reply fixture")]:
        sender.send(message)
        receiver.expect("Peer: " + message + r"\n", "message")
    guest.send("/quit")
    host.expect(r"Peer ended the session\.", "peer quit")
    for peer in (host, guest):
        peer.expect(r"Session closed\.", "close")
        if peer.wait() != 0:
            raise Failure("chat exit")


def run_pair(host, guest, transfer, scenario=None):
    host.expect(MENU, "host menu")
    host.send("H")
    identifier = host.expect(r"Host ID: ([0-9a-f]{64})\n", "host id")[1]
    invitation = host.expect(r"Invitation: ([^\n]+\.v2)\n", "invitation")[1]
    download = transfer(invitation)
    guest.expect(MENU, "guest menu")
    guest.send("J")
    if guest.expect(JOIN, "join prompt")["legacy"]:
        guest.send(identifier)
        guest.expect(r"Full path to the downloaded invitation file \(or /quit\) >", "guest path")
    guest.send(f'"{download}"')
    # RC6–RC9 proceed straight to comparison. Never queue consent with the path.
    reply = guest.expect(f"{REVIEW}|{GUEST_CODE}", "guest review or compare")
    if reply["code"] is None:
        guest.send("/join")
        reply = guest.expect(GUEST_CODE, "guest compare")
    our_code = host.expect(r"Join request\. Compare ([0-9a-f]{12}) with your guest separately\.", "host compare")[1]
    if reply["code"] != our_code:
        raise Failure("comparison mismatch")
    host.expect(r"Otherwise type /reject\.", "approval prompt")
    (scenario or happy_chat)(host, guest)


def run_local(binary, scenario=None):
    command = [str(Path(binary).resolve(strict=True))]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        download = root / "test download.v2"
        invitation = None
        original = None

        def transfer(source):
            nonlocal invitation, original
            invitation = Path(source)
            pattern = (r"Session Chat Invitations/invitation-[0-9a-f]{32}\.v2" if WINDOWS else
                       r"session-chat-l1-[0-9a-f]{32}/direct/invitation\.v2")
            relative = invitation.relative_to(root).as_posix()
            if not re.fullmatch(pattern, relative) or invitation.resolve() != invitation:
                raise Failure("invitation location")
            original = read_invitation(invitation)
            with open(download, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as file:
                file.write(original)
            return str(download)

        with Terminal(command, str(root)) as host, Terminal(command, str(root)) as guest:
            run_pair(host, guest, transfer, scenario)
        if (invitation.exists() or any(root.glob("session-chat-l1-*"))
                or not download.is_file() or read_invitation(download) != original
                or (WINDOWS and not invitation.parent.is_dir())):
            raise Failure("invitation cleanup")


def check(binary):
    with tempfile.TemporaryDirectory() as directory:
        with Terminal([str(Path(binary).resolve(strict=True))], directory) as peer:
            peer.expect(MENU, "menu")
            peer.send("J")
            legacy = peer.expect(JOIN, "join prompt")["legacy"]
            peer.send("invalid")
            field = "host ID" if legacy else "invitation or host ID"
            peer.expect(rf"Invalid {field}\. Try again or type /quit >", "invalid invitation")
            peer.send("/quit")
            if peer.wait() != 0:
                raise Failure("menu exit")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("--check", "--live"):
        sys.exit("usage: chat_driver.py (--check|--live) BINARY")
    mode = sys.argv[1][2:]
    if mode == "live":
        print("Live Fast test. Public N0 services may observe addresses and timing.", flush=True)
    try:
        (check if mode == "check" else run_local)(sys.argv[2])
    except Failure as error:
        sys.exit("Chat failed at " + str(error))
    except (Exception, KeyboardInterrupt):
        sys.exit("Chat failed at terminal setup, process I/O or interruption")
    print(f"chat_driver={mode} status=pass")
