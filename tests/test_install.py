import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONFIG = ROOT / "systemd" / "ravelin.logrotate"

NS_SCRIPT = """\
#!/usr/bin/env bash
set -euo pipefail
mount --make-rprivate /
mount --bind "$1/etc" /etc
mount --bind "$1/opt" /opt
mount --bind "$1/run" /run
mount --bind "$1/var" /var
export PATH="$1/bin:$PATH"
cd "$2"
case "$3" in
    install) bash scripts/install.sh ;;
    uninstall) bash scripts/uninstall.sh --yes ;;
    rotate-dry) "$4" -d -s "$1/logrotate.state" /etc/logrotate.d/ravelin ;;
    rotate) "$4" -f -s "$1/logrotate.state" /etc/logrotate.d/ravelin ;;
    *) exit 2 ;;
esac
"""


class InstallUninstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.unshare = shutil.which("unshare")
        if cls.unshare is None:
            raise unittest.SkipTest("unshare is not installed")
        probe = subprocess.run(
            [cls.unshare, "-Urm", "true"], capture_output=True, text=True)
        if probe.returncode != 0:
            raise unittest.SkipTest(
                f"user namespaces unavailable: {probe.stderr.strip()}")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name)
        self.logrotate = shutil.which("logrotate") or "logrotate"
        for directory in (
                "etc/systemd/system", "etc/logrotate.d", "opt/ravelin/bin",
                "opt/ravelin/python", "run", "var/log", "bin"):
            (self.base / directory).mkdir(parents=True, exist_ok=True)
        self.repo = self.base / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "python").mkdir()
        (self.repo / "systemd").mkdir()
        (self.repo / "bin").mkdir()
        for name in ("install.sh", "uninstall.sh"):
            shutil.copy2(ROOT / "scripts" / name, self.repo / "scripts" / name)
        for source in (ROOT / "python").glob("*.py"):
            shutil.copy2(source, self.repo / "python" / source.name)
        snorpy_src = ROOT / "python" / "snorpy"
        snorpy_dst = self.repo / "python" / "snorpy"
        snorpy_dst.mkdir()
        for source in snorpy_src.glob("*.py"):
            shutil.copy2(source, snorpy_dst / source.name)
        for name in ("ravelin.service", "ravelin-honeypot.service",
                     "ravelin.logrotate"):
            shutil.copy2(ROOT / "systemd" / name, self.repo / "systemd" / name)
        shutil.copy2(ROOT / "policy.yaml", self.repo / "policy.yaml")
        stub = "#!/usr/bin/env bash\nexit 0\n"
        for name in ("ravelin-daemon", "ravelin-engine"):
            path = self.repo / "bin" / name
            path.write_text(stub, encoding="utf-8")
            path.chmod(0o755)
        systemctl = self.base / "bin" / "systemctl"
        systemctl.write_text(stub, encoding="utf-8")
        systemctl.chmod(0o755)
        self.ns_script = self.base / "ns.sh"
        self.ns_script.write_text(NS_SCRIPT, encoding="utf-8")
        self.ns_script.chmod(0o755)
        self.dest = self.base / "etc/logrotate.d/ravelin"
        self.unrelated = self.base / "etc/logrotate.d/unrelated.conf"
        self.unrelated.write_text("unrelated\n", encoding="utf-8")

    def run_ns(self, action):
        return subprocess.run(
            [self.unshare, "-Urm", "bash", str(self.ns_script),
             str(self.base), str(self.repo), action, self.logrotate],
            capture_output=True, text=True)

    def assert_unrelated_unchanged(self):
        self.assertEqual(self.unrelated.read_text(encoding="utf-8"),
                         "unrelated\n")

    def test_install_is_idempotent_and_preserves_unrelated_config(self):
        first = self.run_ns("install")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(self.dest.read_bytes(), CONFIG.read_bytes())
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o644)
        runtime = self.base / "run/ravelin"
        self.assertEqual(stat.S_IMODE(runtime.stat().st_mode), 0o755)
        logdir = self.base / "var/log/ravelin"
        self.assertEqual(stat.S_IMODE(logdir.stat().st_mode), 0o755)
        self.assert_unrelated_unchanged()
        second = self.run_ns("install")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.dest.read_bytes(), CONFIG.read_bytes())
        self.assert_unrelated_unchanged()

    @unittest.skipUnless(shutil.which("logrotate"), "logrotate is not installed")
    def test_installed_config_rotates_both_logs(self):
        result = self.run_ns("install")
        self.assertEqual(result.returncode, 0, result.stderr)
        logdir = self.base / "var/log/ravelin"
        logdir.mkdir(parents=True, exist_ok=True)
        honeypot = logdir / "honeypot.jsonl"
        alerts = logdir / "alerts.jsonl"
        blocks = logdir / "blocks.jsonl"
        honeypot.write_text('{"event":"connect"}\n', encoding="utf-8")
        alerts.write_text('{"event":"alert"}\n', encoding="utf-8")
        blocks.write_text('{"event":"block"}\n', encoding="utf-8")
        debug = self.run_ns("rotate-dry")
        self.assertEqual(debug.returncode, 0, debug.stderr)
        forced = self.run_ns("rotate")
        self.assertEqual(forced.returncode, 0, forced.stderr)
        self.assertTrue(pathlib.Path(str(honeypot) + ".1.gz").exists())
        self.assertTrue(pathlib.Path(str(alerts) + ".1.gz").exists())
        self.assertTrue(pathlib.Path(str(blocks) + ".1.gz").exists())
        with honeypot.open("a", encoding="utf-8") as handle:
            handle.write('{"event":"connect","src_ip":"203.0.113.9"}\n')
        with alerts.open("a", encoding="utf-8") as handle:
            handle.write('{"event":"alert","src":"203.0.113.9"}\n')
        with blocks.open("a", encoding="utf-8") as handle:
            handle.write('{"event":"block","ip":"203.0.113.9"}\n')
        self.assertEqual(len(honeypot.read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(len(alerts.read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(len(blocks.read_text(encoding="utf-8").splitlines()), 1)

    def test_uninstall_is_idempotent_and_removes_only_ravelin_config(self):
        self.dest.write_text("ravelin\n", encoding="utf-8")
        first = self.run_ns("uninstall")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertFalse(self.dest.exists())
        self.assert_unrelated_unchanged()
        second = self.run_ns("uninstall")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertFalse(self.dest.exists())
        self.assert_unrelated_unchanged()


if __name__ == "__main__":
    unittest.main()
