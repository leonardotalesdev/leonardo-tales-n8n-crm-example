"""Exercise ask() in memory only. Run with python3 -I -S -B tests/test_cancel.py."""
import datetime as dt
import importlib.util
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


PACKAGE = Path(__file__).resolve().parents[1]
NOW = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)


def load_decide(profile):
    path = PACKAGE / profile / "decide.py"
    spec = importlib.util.spec_from_file_location(profile + "_decide", path)
    module = importlib.util.module_from_spec(spec)
    # Both profiles insert their own checks directory and import the same names.
    with patch.object(sys, "path", sys.path.copy()), patch.dict(sys.modules):
        sys.modules.pop("human", None)
        sys.modules.pop("check_state", None)
        spec.loader.exec_module(module)
    return module


class CancelCases:
    @classmethod
    def setUpClass(cls):
        cls.decide = load_decide(cls.profile)

    def check_input(self, text, attempts, *, timeout=False):
        entry = {"card": {"example": "synthetic"}, "nonce": "a" * 32}
        stream = io.StringIO(text)
        ready = [] if timeout else [stream]
        expected = TimeoutError if timeout else InterruptedError
        with (
            patch.object(sys, "stdin", stream),
            patch.object(sys, "stdout", io.StringIO()),
            patch.object(self.decide, "now", return_value=NOW),
            patch.object(self.decide.select, "select", return_value=(ready, [], [])) as poll,
            self.assertRaises(expected),
        ):
            self.decide.ask(entry, NOW + dt.timedelta(seconds=30))
        self.assertEqual(poll.call_count, attempts)
        poll.assert_called_with([stream], [], [], 30)
        self.assertEqual(stream.tell(), 0 if timeout else len(text))

    def test_blank(self):
        self.check_input("\n", 1)

    def test_cancel(self):
        self.check_input("IPTAL\n", 1)

    def test_three_malformed_lines(self):
        self.check_input("bad\nwrong\nunknown\n", 3)

    def test_timeout_without_reading(self):
        self.check_input("unread\n", 1, timeout=True)


class EvidenceTest(CancelCases, unittest.TestCase):
    profile = "evidence"


class RecoveryTest(CancelCases, unittest.TestCase):
    profile = "recovery"


if __name__ == "__main__":
    unittest.main(verbosity=2)
