import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONFIG = ROOT / "systemd" / "ravelin.logrotate"


class LogrotateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logrotate = shutil.which("logrotate")
        if cls.logrotate is None:
            raise unittest.SkipTest("logrotate is not installed")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = pathlib.Path(self.tmp.name)
        self.log = directory / "honeypot.jsonl"
        self.log.write_text('{"event":"connect"}\n', encoding="utf-8")
        self.events = directory / "autoblock.jsonl"
        self.events.write_text('{"event":"block"}\n', encoding="utf-8")
        self.state = directory / "logrotate.state"
        self.config = directory / "ravelin.conf"
        text = CONFIG.read_text(encoding="utf-8")
        text = text.replace("/var/log/ravelin/honeypot.jsonl", str(self.log))
        text = text.replace("/var/log/ravelin/autoblock.jsonl", str(self.events))
        self.config.write_text(text, encoding="utf-8")

    def test_directives_preserved_without_delaycompress(self):
        lines = [line.strip() for line in
                 CONFIG.read_text(encoding="utf-8").splitlines()]
        for directive in ("daily", "rotate 14", "compress", "missingok",
                          "notifempty", "copytruncate"):
            self.assertIn(directive, lines)
        text = CONFIG.read_text(encoding="utf-8")
        self.assertIn("/var/log/ravelin/honeypot.jsonl", text)
        self.assertIn("/var/log/ravelin/autoblock.jsonl", text)
        self.assertNotIn("delaycompress", lines)

    def test_debug_and_forced_rotation_compress_first_backup(self):
        debug = subprocess.run(
            [self.logrotate, "-d", "-s", str(self.state), str(self.config)],
            capture_output=True, text=True)
        self.assertEqual(debug.returncode, 0, debug.stderr)

        forced = subprocess.run(
            [self.logrotate, "-f", "-s", str(self.state), str(self.config)],
            capture_output=True, text=True)
        self.assertEqual(forced.returncode, 0, forced.stderr)
        backup = pathlib.Path(str(self.log) + ".1.gz")
        self.assertTrue(backup.exists())
        events_backup = pathlib.Path(str(self.events) + ".1.gz")
        self.assertTrue(events_backup.exists())

        with self.log.open("a", encoding="utf-8") as handle:
            handle.write('{"event":"connect","src_ip":"203.0.113.9"}\n')
        with self.events.open("a", encoding="utf-8") as handle:
            handle.write('{"event":"block","ip":"203.0.113.9"}\n')
        self.assertEqual(len(self.log.read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(
            len(self.events.read_text(encoding="utf-8").splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
