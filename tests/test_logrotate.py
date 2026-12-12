import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONFIG = ROOT / "systemd" / "ravelin.logrotate"
LOGS = (
    "/var/log/ravelin/honeypot.jsonl",
    "/var/log/ravelin/alerts.jsonl",
    "/var/log/ravelin/blocks.jsonl",
)


class LogrotateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.logrotate = shutil.which("logrotate")
        if cls.logrotate is None:
            raise unittest.SkipTest("logrotate is not installed")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = pathlib.Path(self.tmp.name)
        self.paths = []
        text = CONFIG.read_text(encoding="utf-8")
        for name in LOGS:
            target = self.directory / pathlib.Path(name).name
            target.write_text('{"event":"connect"}\n', encoding="utf-8")
            self.paths.append(target)
            text = text.replace(name, str(target))
        self.state = self.directory / "logrotate.state"
        self.config = self.directory / "ravelin.conf"
        self.config.write_text(text, encoding="utf-8")

    def test_directives_preserved_without_delaycompress(self):
        lines = [line.strip() for line in
                 CONFIG.read_text(encoding="utf-8").splitlines()]
        for directive in ("daily", "rotate 14", "compress", "missingok",
                          "notifempty", "copytruncate"):
            self.assertIn(directive, lines)
        text = CONFIG.read_text(encoding="utf-8")
        for name in LOGS:
            self.assertIn(name, text)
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
        for path in self.paths:
            backup = pathlib.Path(str(path) + ".1.gz")
            self.assertTrue(backup.exists(), backup)
            with path.open("a", encoding="utf-8") as handle:
                handle.write('{"event":"connect"}\n')
            self.assertEqual(len(path.read_text(encoding="utf-8").splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
