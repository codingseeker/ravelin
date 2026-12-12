import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from snorpy.honeypot import Honeypot, check_log_path


class HoneypotTests(unittest.TestCase):
    def make(self, **overrides):
        values = {
            "bind": "127.0.0.1",
            "ports": [2222],
            "log_path": "/tmp/honeypot-test.jsonl",
            "banner": b"SSH-2.0-test\r\n",
            "read_timeout": 1.0,
            "max_read": 64,
            "rate_limit": 2,
            "rate_window": 60.0,
        }
        values.update(overrides)
        return Honeypot(**values)

    def test_rate_limit_window_counts_per_source(self):
        service = self.make()
        self.assertFalse(service.rate_limited("203.0.113.7"))
        self.assertFalse(service.rate_limited("203.0.113.7"))
        self.assertTrue(service.rate_limited("203.0.113.7"))
        self.assertFalse(service.rate_limited("203.0.113.8"))

    def test_rate_limit_expires_after_window(self):
        service = self.make(rate_limit=1, rate_window=0.01)
        self.assertFalse(service.rate_limited("203.0.113.7"))
        service.rate["203.0.113.7"][0] -= 1.0
        self.assertFalse(service.rate_limited("203.0.113.7"))

    def test_check_log_path_accepts_writable_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "honeypot.jsonl"
            self.assertTrue(check_log_path(str(path)))
            self.assertTrue(path.exists())

    def test_check_log_path_rejects_missing_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "missing" / "honeypot.jsonl"
            import contextlib
            import io
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertFalse(check_log_path(str(path)))


if __name__ == "__main__":
    unittest.main()
