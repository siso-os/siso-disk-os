"""Doctor safety, login purity and tracked-file privacy regressions."""
from contextlib import closing, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
from types import SimpleNamespace
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os import cli, doctor_fix, fleet, hud
from disk_os.btrfs import PosixEngine
from disk_os.policy import Policy
from disk_os.scanner import init_db

ROOT = Path(__file__).resolve().parents[1]


class Sandbox(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.state = self.home / ".local/state/siso-disk"
        self.enterContext(patch.dict(os.environ, {"HOME": str(self.home), "SISO_DISK_POLICY": "",
                                                  "XDG_STATE_HOME": str(self.state.parent),
                                                  "XDG_CONFIG_HOME": str(self.home / ".config")}))

    def invoke(self, *args):
        with redirect_stdout(StringIO()) as out:
            code = cli.main(list(args))
        return code, out.getvalue()


class Doctor(Sandbox):
    def setUp(self):
        super().setUp()
        self.engine = self.enterContext(patch.object(cli, "detect_engine")).return_value
        self.health = PosixEngine().fs_health("/")
        self.engine.fs_health.return_value = replace(self.health, df_free_bytes=90 * cli.GIB)
        for name, value in (("root_kind", "persistent"), ("list_issues", []),
                            ("detect_orphaned_headless_browsers", []), ("stale_persistent_entries", {"count": 0}),
                            ("collect_cpu", {"cores_idle": None, "error": "no reading", "load_1m": None})):
            self.enterContext(patch.object(cli, name, return_value=value))

    def test_worst_severity_controls_status_exit_and_payload(self):
        for free, status, expected in ((10, "CRITICAL", 1), (20, "DEGRADED", 0), (80, "HEALTHY", 0)):
            self.engine.fs_health.return_value = replace(self.health, df_free_bytes=free * cli.GIB)
            code, raw = self.invoke("doctor", "--json")
            result = json.loads(raw)
            self.assertEqual((code, result["ok"], result["data"]["status"]), (expected, expected == 0, status))
            self.assertEqual(bool(result["data"]["findings"]), free < 30)
            with patch.object(cli, "units_stale", return_value={"stale": ["timer"], "profile": "linux-vps"}):
                code, text = self.invoke("doctor")
                self.assertEqual(code, expected)
                self.assertIn("CRITICAL" if expected else "DEGRADED", text)
                self.assertIn("units-stale", text)

    def test_apply_requires_fix(self):
        self.assertEqual(self.invoke("doctor", "--apply")[0], 2)

    def test_layout_reports_shortfall_and_split_without_moving_data(self):
        cache = self.home / "cache"
        cache.mkdir()
        policy = Policy(worktree_roots=(str(self.home),), cache_paths=(str(cache),), profile="mac-server")
        real_stat = os.stat

        def devices(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if path == str(cache):
                return SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev + 1)
            return info

        with patch.object(doctor_fix.shutil, "disk_usage", return_value=SimpleNamespace(free=29 * cli.GIB)), \
             patch.object(os, "stat", side_effect=devices):
            actions = list(doctor_fix._layout(policy))
        self.assertEqual([a["status"] for a in actions], ["below floor", "split"])
        self.assertIn("1024 MiB", actions[0]["detail"])
        self.assertIn(str(cache), actions[1]["detail"])

    def test_only_closed_stale_policy_cache_files_are_removed(self):
        root = self.home / "tmp"
        root.mkdir(mode=0o700)
        old = time.time() - 96 * 3600
        targets = [root / n for n in ("stale.tmp", "busy.tmp", "protected.tmp", "unknown", "fresh.tmp", ".env.tmp")]
        stale, busy, protected, unknown, fresh, secret = targets
        outside = self.home / "outside.tmp"
        for path in targets + [outside]:
            path.write_text("data")
            if path != fresh:
                os.utime(path, (old, old))
        (root / "link.tmp").symlink_to(outside)
        local = root / "open-here.tmp"
        local.write_text("still open")
        os.utime(local, (old, old))
        self.enterContext(local.open())
        policy = self.home / "policy.json"
        policy.write_text(json.dumps({"tmp_roots": [str(root)], "tmp_classes": {"cache": ["*.tmp"]},
                                      "sacred_paths": [str(protected)]}))
        argv = ("doctor", "--json", "--policy", str(policy), "--fix")
        script = "import sys; f = open(sys.argv[1]); print('ready', flush=True); sys.stdin.read()"
        with subprocess.Popen([sys.executable, "-c", script, str(busy)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as holder:
            try:
                self.assertEqual(holder.stdout.readline(), b"ready\n")
                code, raw = self.invoke(*argv)
                self.assertEqual(code, 0)
                fix = json.loads(raw)["data"]["fix"]
                self.assertTrue(fix["dry_run"])
                self.assertTrue(any(a["status"] == "would remove" for a in fix["actions"]), fix)
                self.assertFalse(self.state.exists())
                self.assertTrue(stale.exists())
                code, raw = self.invoke(*argv, "--apply")
                self.assertEqual(code, 0, raw)
                self.assertFalse(json.loads(raw)["data"]["fix"]["dry_run"])
                self.assertFalse(stale.exists(), raw)
                self.assertTrue(local.exists())
                for kept in (busy, protected, unknown, fresh, secret, outside, root / "link.tmp"):
                    self.assertEqual(kept.read_text(), "data")
            finally:
                holder.stdin.close()

    def test_passive_checkpoint_respects_reader_and_excludes_foreign_db(self):
        index = self.state / "index.sqlite"
        foreign = self.state / "other.sqlite"
        with closing(init_db(str(index))) as writer, closing(sqlite3.connect(index)) as reader:
            writer.execute("CREATE TABLE test (n INTEGER)")
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT * FROM test").fetchall(), [])
            writer.execute("INSERT INTO test VALUES(1)")
            writer.commit()
            foreign.write_bytes(b"unrelated")
            pol = Policy(sqlite_watches=(str(foreign),))

            def statuses(apply):
                rows = doctor_fix.repair(pol, apply=apply)["actions"]
                return [r["status"] for r in rows if r["kind"] == "sqlite"]

            self.assertEqual(statuses(False), ["would checkpoint"])
            self.assertEqual(statuses(True), ["deferred"])
            self.assertEqual(reader.execute("SELECT * FROM test").fetchall(), [])
            reader.rollback()
            self.assertEqual(reader.execute("SELECT * FROM test").fetchall(), [(1,)])
            self.assertEqual(statuses(True), ["checkpointed"])
            self.assertEqual(foreign.read_bytes(), b"unrelated")

    def test_units_repair_uses_only_enabled_rendered_names(self):
        self.state.mkdir(parents=True)
        (self.state / "machine.json").write_text(json.dumps({"profile": "linux-workstation"}))
        folder = self.home / ".config/systemd/user"
        folder.mkdir(parents=True)
        guard = folder / "siso-disk-guard.timer"
        paused = folder / "siso-disk-scan.timer"
        other = folder / "custom.timer"
        for path in (guard, paused, other):
            path.write_bytes(b"\xff")
        with patch.object(fleet.platform, "system", return_value="Linux"), \
             patch.object(fleet, "_scheduler_enabled", side_effect=lambda n, _: n == guard.name), \
             patch.object(fleet, "_activate", return_value=[guard.name]) as activate:
            self.assertEqual(self.invoke("doctor", "--fix")[0], 0)
            self.assertEqual(guard.read_bytes(), b"\xff")
            activate.assert_not_called()
            self.assertEqual(self.invoke("doctor", "--fix", "--apply")[0], 0)
            self.assertIn("[Timer]", guard.read_text())
            self.assertEqual(activate.call_args.args[0], [guard.name])
            for path in (paused, other):
                self.assertEqual(path.read_bytes(), b"\xff")

    def test_refresh_keeps_systemd_mask(self):
        mask = self.home / ".config/systemd/user/siso-disk-guard.timer"
        mask.parent.mkdir(parents=True)
        mask.symlink_to("/dev/null")
        with patch.object(fleet.platform, "system", return_value="Linux"):
            fleet.install_agent("linux-workstation", home_dir=str(self.home), refresh_units=True, enable_schedulers=False)
        self.assertEqual(os.readlink(mask), "/dev/null")

    def test_refresh_respects_disabled_unloaded_and_failed_probes(self):
        for system, profile in (("Linux", "linux-workstation"), ("Darwin", "mac-server")):
            calls = []

            def run(argv, **kwargs):
                calls.append(list(argv))
                output, code = "", 0
                if "is-enabled" in argv:
                    if "scan" in argv[-1]:
                        raise subprocess.TimeoutExpired(argv, 3)
                    output = "enabled\n" if "guard" in argv[-1] else "disabled\n"
                if "list" in argv:
                    code = 0 if "guard" in argv[-1] or "scan" in argv[-1] else 113
                if "print-disabled" in argv:
                    output = '"com.siso.disk-scan" => disabled'
                return subprocess.CompletedProcess(argv, code, output, "")

            with patch.object(fleet.platform, "system", return_value=system), \
                 patch.object(fleet.shutil, "which", return_value="systemctl"), \
                 patch.object(fleet.subprocess, "run", side_effect=run):
                result = fleet.install_agent(profile, home_dir=str(self.home), refresh_units=True)
            self.assertEqual(len(result["activated"]), 1, calls)
            self.assertIn("guard", result["activated"][0])
            self.assertFalse(any("enable" in c for c in calls))
            changed = [c for c in calls if set(c) & {"bootout", "bootstrap", "restart", "try-restart"}]
            self.assertTrue(changed)
            self.assertTrue(all("guard" in c[-1] for c in changed), calls)


class Hud(Sandbox):
    def test_no_probes_and_no_writes_on_cold_home(self):
        with patch("subprocess.run", side_effect=AssertionError), patch("os.scandir", side_effect=AssertionError), \
             patch("os.listdir", side_effect=AssertionError), patch.object(Policy, "load", side_effect=AssertionError):
            self.assertEqual(self.invoke("hud"), (0, "DISK IDLE | no heartbeat yet\n"))
        self.assertEqual(list(self.home.iterdir()), [])

    def test_local_snapshots_only(self):
        self.state.mkdir(parents=True)
        now = int(time.time())
        heartbeat = self.state / "heartbeat.json"
        disk = {"free_gb": 184, "floor_gb": 30, "state": "healthy"}
        (self.state / "guard.json").write_text(json.dumps({"ts": now - 240}))
        (self.state / "fleet.json").write_text(json.dumps({"ts": now, "total": 3, "ok": 3}))
        for state, level in (("healthy", "OK"), ("watch", "WARN"), ("hold", "CRIT")):
            disk["state"] = state
            heartbeat.write_text(json.dumps({"ts": now, "disk": disk, "burn": {"days_to_floor": 12}}))
            self.assertEqual(hud.render(), f"DISK {level} | 184 GiB free | floor 30 | 12d runway | guard 4m | fleet 3/3")
        heartbeat.write_text(json.dumps({"ts": now, "v": 2, "free_mib": 1024, "floor_mib": 2048, "state": 0}))
        self.assertTrue(hud.render().startswith("DISK CRIT | 1 GiB free"))
        heartbeat.write_text(json.dumps({"ts": now - 7300, "disk": disk}))
        self.assertIn("stale", hud.render())
        heartbeat.write_text("{")
        self.assertIn("IDLE", hud.render())


class Privacy(Sandbox):
    def test_repository_and_injected_leaks(self):
        script = ROOT / "tests/private-check.sh"
        subprocess.run(["bash", script], cwd=ROOT, check=True)
        subprocess.run(["git", "init", "-q"], cwd=self.home, check=True)
        fixture = self.home / "test file"
        fixture.write_text(" ".join(f"/{base}/{name}" for base in ("Users", "home")
                                    for name in ("user", "runner", "example", "test")))
        subprocess.run(["git", "add", fixture.name], cwd=self.home, check=True)
        env = dict(os.environ, PRIVATE_TERMS="fixture-organization")
        subprocess.run(["bash", script], cwd=self.home, env=env, check=True)
        leaks = ["/home/" + "fixture-account", "/Users/" + "fixture-account", "100." + "127.2.1",
                 "-----BEGIN " + "RSA PRIVATE KEY-----", "box." + "internal", env["PRIVATE_TERMS"]]
        leaks.extend(prefix + "a" * 36 for prefix in ("ghp_", "github_pat_", "sk-", "AIza"))
        for leak in leaks:
            fixture.write_bytes(b"\x00" + leak.encode())
            result = subprocess.run(["bash", script], cwd=self.home, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(leak, result.stdout + result.stderr)
