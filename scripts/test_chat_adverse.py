"""Offline checks for the negative chat scenarios."""

import contextlib
import io
import re
import unittest
from unittest.mock import call, patch

import chat_adverse as chat


class Peer:
    def __init__(self, output, status, events):
        self.output = output
        self.status = status
        self.events = events
        self.connected = False
        self.repeats = False

    def send(self, line):
        self.events.append(line)

    def expect(self, pattern, stage):
        if not re.search(pattern, self.output):
            raise chat.Failure(stage)

    def wait(self, timeout):
        assert timeout == 30
        self.events.append(self.status)
        return self.status


class AdverseTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.host = Peer("Join declined.", 0, self.events)
        self.guest = Peer("Session ended (connection closed before approval completed. "
                          "Check the host terminal).", 1, self.events)

    def test_reject(self):
        chat.reject(self.host, self.guest)
        self.assertEqual(self.events, ["/reject", 0, 1])

    def test_repeat_menu_exits_successfully_after_rejection(self):
        self.guest.repeats = self.host.repeats = True
        self.guest.status = 0
        chat.reject(self.host, self.guest)
        self.guest.status = 1
        with self.assertRaisesRegex(chat.Failure, "^guest exit$"):
            chat.reject(self.host, self.guest)

    def test_withdraw_requires_guest_exit_before_host_decides(self):
        self.guest.output = "Session ended (join cancelled)."
        chat.withdraw(self.host, self.guest)
        self.assertEqual(self.events, ["/quit", 1, "/reject", 0])

    def test_unrelated_failure_is_not_a_rejection_or_withdrawal(self):
        self.guest.output = "Session ended (host unavailable)."
        for scenario in (chat.reject, chat.withdraw):
            with self.assertRaises(chat.Failure):
                scenario(self.host, self.guest)

    def test_wrong_exit_or_any_connection_fails(self):
        for peer in (self.host, self.guest):
            with patch.object(peer, "status", 2), self.assertRaises(chat.Failure):
                chat.reject(self.host, self.guest)
            with patch.object(peer, "connected", True), self.assertRaises(chat.Failure):
                chat.reject(self.host, self.guest)

    def test_abnormal_exit_without_output_is_identified_separately(self):
        self.guest.status = -1
        self.guest.output = ""
        with self.assertRaisesRegex(chat.Failure, "^guest exit$"):
            chat.reject(self.host, self.guest)

    @patch("chat_adverse.run_local")
    def test_live_is_explicit_and_uses_fresh_pairs(self, run):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            for args in ([], ["binary"], ["--live"], ["--other", "binary"]):
                self.assertEqual(chat.main(args), 2)
            run.assert_not_called()
            self.assertEqual(chat.main(["--live", "binary"]), 0)
        self.assertEqual(run.call_args_list, [
            call("binary", scenario=chat.reject), call("binary", scenario=chat.withdraw)])

    @patch("chat_adverse.run_local", side_effect=OSError("sensitive cleanup failure"))
    def test_cleanup_failure_stops_without_leaking(self, run):
        output = io.StringIO()
        with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
            self.assertEqual(chat.main(["--live", "private file"]), 1)
        run.assert_called_once()
        self.assertIn("scenario=reject status=fail", output.getvalue())
        self.assertNotIn("sensitive", output.getvalue())
        self.assertNotIn("private", output.getvalue())
        self.assertNotIn("status=pass", output.getvalue())


if __name__ == "__main__":
    unittest.main()
