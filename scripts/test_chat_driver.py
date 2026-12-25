"""Offline checks. These never bind an Iroh endpoint."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import chat_driver as driver

# The synthetic peer speaks only after receiving the expected keystrokes.
FAKE = r'''
import os, sys
from pathlib import Path

def take(line):
    assert input() == line

assert sys.stdin.isatty() and sys.stdout.isatty()
assert "DIGITALOCEAN_TOKEN" not in os.environ
print("[H] Host   [J] Import and join   [Q] Quit  > ", end="", flush=True)
role = input()
if role == "H":
    source = Path(os.environ["TMPDIR"]) / ("session-chat-l1-" + "c"*32) / "direct/invitation.v2"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"temporary fixture")
    print("Host ID: " + "f"*64)
    print("Invitation:", source)
    print("Join request. Compare 23456789abcd with your guest separately.")
    print("Otherwise type /reject.")
    take("/approve")
    source.unlink()
    source.parent.rmdir()
    source.parent.parent.rmdir()
else:
    assert role == "J"
    legacy = False
    prompt = "Host ID" if legacy else "Invitation file path or RC6 host ID"
    path = input(prompt + " (or /quit) > ")
    if path == "invalid":
        field = "host ID" if legacy else "invitation or host ID"
        assert input("Invalid " + field + ". Try again or type /quit > ") == "/quit"
        sys.exit(0)
    if legacy:
        assert path == "f"*64
        path = input("Full path to the downloaded invitation file (or /quit) > ")
    else:
        assert path.startswith('"')
    assert Path(path.strip('"')).read_bytes() == b"temporary fixture"
    review = True
    if review and not legacy:
        print("Invitation checked offline. The sender is unverified.")
        print("Fast can expose addresses and timing to peers and N0 services.")
        print("If you trust the sender, type /join to connect. Otherwise press Enter to cancel.")
        take("/join")
    print("Compare 23456789abcd with your host separately.")
print("Connected. Type a message")
take("/status")
print("Connected · 2 members · 120s remaining")
if role == "H":
    take("first fixture")
    print("Peer: reply fixture")
    print("Peer ended the session.")
else:
    print("Peer: first fixture")
    take("reply fixture")
    take("/quit")
print("Session closed.")
'''


@unittest.skipIf(driver.WINDOWS, "Windows ConPTY smoke runs with the packaged binary")
class TerminalTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.binary = Path(root.name) / "test client"

    def program(self, source):
        self.binary.write_text("#!/usr/bin/env python3\n" + source, encoding="utf-8")
        self.binary.chmod(0o700)
        return self.binary

    def test_happy_chat_and_check_use_interactive_terminals(self):
        with patch.dict(os.environ, DIGITALOCEAN_TOKEN="must not inherit"):
            driver.check(self.program(FAKE))
            driver.run_local(self.binary)

    def test_rc6_still_gets_the_id_before_the_file(self):
        driver.check(self.program(FAKE.replace("legacy = False", "legacy = True")))
        driver.run_local(self.binary)

    def test_rc7_to_rc9_proceed_directly_to_comparison(self):
        driver.run_local(self.program(FAKE.replace("review = True", "review = False")))

    def test_partial_review_cannot_trigger_join(self):
        partial = FAKE.replace('Otherwise press Enter to cancel.")', 'Otherwise")\n        sys.exit(0)')
        with self.assertRaisesRegex(driver.Failure, "^guest review or compare$"):
            driver.run_local(self.program(partial))

    def test_new_client_must_redisplay_menu_and_accept_quit(self):
        prompt = 'print("[H] Host   [J] Import and join   [Q] Quit  > ", end="", flush=True)'
        app = FAKE.replace(prompt, 'print("Q exits the app.")\n' + prompt)
        with self.assertRaisesRegex(driver.Failure, "^return to menu$"):
            driver.check(self.program(app))
        finish = prompt + '\ntake("Q")'
        app = app.replace("sys.exit(0)", finish.replace("\n", "\n        ") + "\n        sys.exit(0)")
        driver.check(self.program(app + finish))
        driver.run_local(self.binary)

    def test_comparison_mismatch_never_calls_scenario(self):
        binary = self.program(FAKE.replace(
            "Compare 23456789abcd with your host", "Compare 23456789abce with your host"))
        with self.assertRaisesRegex(driver.Failure, "^comparison mismatch$"):
            driver.run_local(binary, lambda *_: self.fail("reached approval"))

    def test_cleanup_is_checked_before_test_sandbox_removal(self):
        binary = self.program(FAKE.replace("source.parent.parent.rmdir()", "pass"))
        with self.assertRaisesRegex(driver.Failure, "^invitation cleanup$"):
            driver.run_local(binary)

    def test_bounded_read_and_fixed_error_on_failure(self):
        for script in ("print('private draft' * 7000)", "print('private draft')"):
            result = subprocess.run([sys.executable, "-B", driver.__file__, "--check",
                                     self.program(script)], capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertIn(result.stderr, (b"Chat failed at menu\n",
                                          b"Chat failed at terminal output limit\n"))

    def test_timeout_and_control_input(self):
        with driver.Terminal([sys.executable, "-c", "input()"], str(self.binary.parent)) as peer:
            with self.assertRaisesRegex(driver.Failure, "^terminal input$"):
                peer.send("line\n/approve")
            with self.assertRaisesRegex(driver.Failure, "^prompt$"):
                peer.expect("missing", "prompt", timeout=0.2)


class DriverTests(unittest.TestCase):
    def test_control_sequences_can_split_a_prompt(self):
        peer = object.__new__(driver.Terminal)
        peer.raw = bytearray(b"\x1b]0;title\x07[J] Import\x1b[0m and join   [Q] Quit  >\r\n")
        self.assertRegex(peer._text(), driver.MENU)

    def test_handoff_size_and_regular_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "file"
            for data in (b"", b"x" * (driver.LIMIT + 1)):
                path.write_bytes(data)
                with self.assertRaises(driver.Failure):
                    driver.read_invitation(path)
            if not driver.WINDOWS:
                path.write_bytes(b"x")
                alias = path.with_name("link")
                alias.symlink_to(path)
                with self.assertRaises(driver.Failure):
                    driver.read_invitation(alias)
