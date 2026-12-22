"""Resource ABI and failure controls. All local state and Git objects are disposable."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

from disk_os import VERSION, fleet, fleet_plane, fs_ops, pressure, release, telemetry as t
from disk_os.capacity import Workload, decide
from disk_os.cli import main
from disk_os.fingerprint import ORDER, counters, fingerprint, unlinked_sizes
from disk_os.leases import LeaseStore
from disk_os.mutator import quarantine_worktree, undo_quarantine
from disk_os.policy import Policy
from tests.test_phase2_adversarial import _make_linked_worktree
os.environ.setdefault("SISO_MOVE_GUARD_DECISIONS", os.devnull)  # empty pin register; the guard has its own suite
os.environ.setdefault("SISO_MOVE_GUARD_ROOTS", "")  # never the real worktrees, which lead to other disks


class Local(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root), "XDG_CONFIG_HOME": str(self.root),
                                      "HOME": str(self.root), "SISO_DISK_POLICY": ""})
        env.start()
        self.addCleanup(env.stop)

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(list(args)), 0, output.getvalue())
        return json.loads(output.getvalue())


class PlatformTests(Local):
    def test_stripped_path_and_diagnostics(self):
        calls = []

        def probe(args, **kw):
            calls.append(args[0])
            if len(calls) == 1:
                return subprocess.CompletedProcess([], 1, "hw.memsize: 8192000\n", "missing key")
            if len(calls) == 2:
                raise subprocess.TimeoutExpired(args, .45)
            return subprocess.CompletedProcess([], 0, "System-wide memory free percentage: 8%")

        with patch.dict(os.environ, PATH=""), patch("subprocess.run", side_effect=probe):
            m = pressure._probe_macos_memory(self.root)
        self.assertEqual(calls, ["/usr/sbin/sysctl", "/usr/bin/vm_stat", "/usr/bin/memory_pressure"])
        self.assertIn("missing key", m["probe_errors"]["sysctl"])
        self.assertIn("TimeoutExpired", m["probe_errors"]["vm_stat"])
        self.assertEqual(m["memorystatus_level"], 8)
        self.assertIsNone(m["mem_avail_bytes"])
        self.assertIn("memory-pressure", pressure.memory_pressure_reasons(m))
        with patch("subprocess.run", side_effect=FileNotFoundError):
            errors = pressure._probe_macos_memory(self.root)["probe_errors"]
            self.assertEqual(set(errors), {"sysctl", "vm_stat", "memory_pressure"})

    @unittest.skipUnless(sys.platform == "linux", "native Linux syscall helper")
    def test_linux_helper_never_clobbers(self):
        a = self.root / "a"
        a.mkdir()
        (self.root / "b").mkdir()
        st = a.stat()
        with patch.object(fs_ops, "_darwin_rename", side_effect=AssertionError):
            with self.assertRaises(fs_ops.FsOpError):
                fs_ops.safe_rename(str(self.root), "a", str(self.root), "b", st.st_dev, st.st_ino)
            fs_ops.safe_rename(str(self.root), "a", str(self.root), "c", st.st_dev, st.st_ino)
        self.assertEqual((self.root / "c").stat().st_ino, st.st_ino)

    def test_darwin_rename_quarantine_undo_and_collisions(self):
        lane, _, _ = _make_linked_worktree(str(self.root), "mobile")
        policy = Policy(worktree_roots=(str(self.root),))
        store = LeaseStore(str(self.root / "state/state.sqlite"))
        st = os.lstat(lane)

        def exclusive(a, src, b, dst):
            try:
                os.lstat(dst, dir_fd=b)
            except FileNotFoundError:
                return os.rename(src, dst, src_dir_fd=a, dst_dir_fd=b)
            raise FileExistsError(dst)

        with contextlib.ExitStack() as stack:
            if sys.platform != "darwin":
                stack.enter_context(patch.object(fs_ops, "_rename_exclusive", side_effect=exclusive))
                stack.enter_context(patch.object(sys, "platform", "darwin"))
            stack.enter_context(patch.object(fs_ops, "_run_helper", side_effect=AssertionError))
            q = quarantine_worktree(lane, policy, store)
            self.assertFalse(Path(lane).exists())
            undo_quarantine(q["op_id"], store)
            self.assertEqual(os.lstat(lane).st_ino, st.st_ino)
            link = self.root / "link"
            link.symlink_to(lane)
            for parent, name, dst in [(self.root, "mobile", "link"), (self.root, "link", "new"),
                                      (link, "mobile", "new"), (self.root, "../mobile", "new")]:
                with self.assertRaises(fs_ops.FsOpError):
                    fs_ops.safe_rename(str(parent), name, str(self.root), dst, st.st_dev, st.st_ino)
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.lstat(lane).st_ino, st.st_ino)

    def test_darwin_passes_exclusive_flag(self):
        with patch.object(fs_ops.ctypes, "CDLL") as libc:
            func = libc.return_value.renameatx_np
            func.return_value = 0
            fs_ops._rename_exclusive(11, "one", 12, "two")
            func.assert_called_once_with(11, b"one", 12, b"two", 4)
            func.return_value = -1
            with self.assertRaises(OSError):
                fs_ops._rename_exclusive(11, "one", 12, "two")

    def test_strict_wire_even_when_role_overridden(self):
        profile = self.root / "siso-disk/machine.json"
        profile.parent.mkdir()
        profile.write_text(json.dumps({"profile": fleet.LOCAL_ONLY}))
        pr = {"engine": "apfs", "os": "darwin", "disk": dict(total_bytes=10**11, free_bytes=3*10**10,
              free_structural_bytes=4*10**10), "memory": {}, "vm": {}}
        with patch.object(fleet_plane, "collect_pressure", return_value=pr):
            hb = self.cli("heartbeat", "--role", "linux-workstation", "--node", "private", "--json")
            self.assertEqual(hb, json.loads(profile.with_name("heartbeat.json").read_text()))
            self.assertTrue(fleet_plane.validate_numeric_heartbeat(hb)[0])
            self.assertLess(len(json.dumps(hb).encode()), 1024)
            self.assertTrue(all(type(n) is int for n in hb.values()))
            for invalid in (dict(hb, path=0), dict(hb, free_mib="/private"), dict(hb, ts=True),
                            dict(hb, ram_pct=2.0), dict(hb, state=8), dict(hb, ts=2**200)):
                self.assertFalse(fleet_plane.validate_numeric_heartbeat(invalid)[0])
            node = {"profile": fleet.LOCAL_ONLY, "id": "n1", "ssh": "test"}
            with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(hb))):
                self.assertEqual(fleet_plane._fetch_remote_heartbeat(node)["status"], "ok")
            with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps({"data": hb}))):
                self.assertIsNone(fleet_plane._fetch_remote_heartbeat(node)["heartbeat"])
        units = fleet._render_launchagents("disk", str(self.root), fleet.LOCAL_ONLY)
        self.assertIn("--strict-numeric", units["com.siso.disk-scan.plist"])
        self.assertIn("<integer>300</integer>", units["com.siso.disk-fingerprint.plist"])

    def test_hysteresis_and_manifest(self):
        self.assertEqual([fleet.pressure_state(n, 100) for n in (150, 135, 110, 90, 25)], list(fleet.STATES))
        self.assertEqual(fleet.pressure_state(103, 100, "hold"), "hold")
        self.assertEqual(fleet.pressure_state(105, 100, "hold"), "constrained")
        self.assertEqual(decide(Workload(1, 1, 1, 100), 49, {})["state"], "emergency")
        m = self.cli("release-manifest", "--json")
        self.assertEqual(m["version"], VERSION)
        self.assertEqual(VERSION, fleet_plane.VERSION)
        self.assertRegex(m["source_commit"], "^[a-f0-9]{40}$")
        self.assertEqual(release.manifest(), m)
        for component in ("bin", "disk_os", "native", "hooks"):
            shutil.copytree(release.ROOT / component, self.root / component)
        (self.root / "release.json").write_text(json.dumps(m))
        self.assertEqual(release.manifest(self.root), m)
        (self.root / "disk_os/extra.py").write_text("pass")
        with self.assertRaises(ValueError):
            release.manifest(self.root)


class AccountingTests(Local):
    def test_isolation_and_signed_disposition(self):
        self.assertNotEqual(t.database("one"), t.database("two"))
        t.disposition("one", "dedupe", str(self.root), 100 << 30, 4096, -2048)
        with t.connect("one") as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(db.execute("PRAGMA journal_size_limit").fetchone()[0], 67108864)
            self.assertEqual(db.execute("PRAGMA max_page_count").fetchone()[0] *
                             db.execute("PRAGMA page_size").fetchone()[0], 256 << 20)
            self.assertEqual(tuple(db.execute("SELECT * FROM disposition_events").fetchone())[-3:],
                             (100 << 30, 4096, -2048))
        with t.connect("two") as db:
            self.assertFalse(db.execute("SELECT * FROM disposition_events").fetchall())

    def test_cap_downsamples_oldest(self):
        with t.connect("one") as db:
            db.executemany("INSERT INTO disposition_events VALUES(NULL,1,1,'test',1,1,?)", [(n,) for n in range(45)])
            with patch.object(t, "CAP", 1):
                t._downsample(db)
            self.assertEqual(tuple(db.execute("SELECT count(*),min(observed_net_df_delta) FROM disposition_events")
                                   .fetchone()), (30, 0))

    def add(self, disk, ram, count=1, lock="a", ts=0, net=0):
        with t.connect("one") as db:
            db.executemany("""INSERT INTO interactions
                (tenant,profile,repo,task_class,lockfile_hash,ts,dev,peak_disk_mib,peak_rss_mib,net_disk_mib,
                 jobs,disk_request,ram_request,outcome)
                VALUES('one','linux','repo','test',?,?,?,?,?,?,1,100,100,0)""",
                [(lock, ts, self.root.stat().st_dev, disk, ram, net)] * count)

    def test_learner_separates_keys_blocks_early_lowering_and_raises_immediately(self):
        self.add(20, 30, 29)
        key = "one", "linux", "repo", "test", "a"
        week = t.WEEK
        self.assertEqual(t.learn("one", now=week)["budgets"][0]["disk_mib"], 100)
        self.assertIsNone(t.learned(key))
        t.learn("one", True, now=week)
        self.assertEqual(t.learned(key), (100, 100))
        self.add(10, 10)
        r = t.learn("one", True, now=week)["budgets"][0]
        self.assertEqual(r["disk_ewma"], 18)
        self.assertEqual(t.learned(key), (95, 95))
        self.add(1, 1)
        t.learn("one", True, now=week + 2)
        self.assertEqual(t.learned(key), (95, 95))
        self.add(250, 1)
        r = t.learn("one", True, now=week * 2, ram_floor=98)["budgets"][0]
        self.assertEqual(r["disk_p95"], 20)
        self.assertEqual(t.learned(key), (250, 98))
        self.assertEqual(t.learn("one", True)["budgets"], [])
        self.add(2, 2, lock="other")
        t.learn("one", True)
        self.assertEqual(t.learned((*key[:-1], "other")), (100, 100))
        self.assertEqual(Policy().classify(str(self.root))[0], "L4")

    def test_real_supervisor_exit_and_claim_inheritance(self):
        runner = """import sys
from disk_os.claims import pool
with pool() as p:
    if p.total.jobs != 1: sys.exit(92)
import os
fds = [fd for fd in range(3, 256) if os.path.exists('/proc/self/fd/'+str(fd))]
if sys.platform == 'linux' and not fds: sys.exit(93)
sys.exit(27)
"""
        for via_env in (False, True):
            with patch.dict(os.environ, SISO_DISK_TRACK=str(int(via_env))), \
                    patch("disk_os.capacity.collect_memory", return_value=dict(mem_total_bytes=1<<30, mem_avail_bytes=1<<29)):
                argv = ["run", "--floor", "0", "--path", str(self.root), "--ram-gib", ".01", "--disk-gib", ".01"]
                if not via_env:
                    argv.append("--track")
                self.assertEqual(main(argv + ["--", sys.executable, "-c", runner]), 27)
            with t.connect("default") as db:
                r = db.execute("SELECT * FROM interactions ORDER BY seq DESC").fetchone()
                self.assertEqual(r["outcome"], 27)
                self.assertGreater(r["peak_rss_mib"], 0)
                self.assertGreaterEqual(r["peak_disk_mib"], 0)
        from disk_os.claims import pool
        with pool() as state:
            self.assertEqual(state.total.jobs, 0)

    def test_five_minute_residual_order_and_dedup(self):
        self.assertEqual(unlinked_sizes("p7\nf3\nD0x4\ni8\ns20\np8\nf4\nD0x4\ns20\ni8\n"), {(4, 8): 20})
        policy = Policy(tenant="one")
        base = dict.fromkeys(ORDER, 0)
        fs = Mock(f_frsize=1, f_bavail=1000)
        with patch("disk_os.fingerprint.counters", return_value=base), patch("os.statvfs", return_value=fs):
            self.assertEqual(fingerprint(policy, now=0)["status"], "baseline")
            self.assertEqual(fingerprint(policy, now=299)["status"], "waiting")
            self.add(1, 1, ts=150, net=10/t.MIB)
            with t.connect("one") as db:
                db.execute("UPDATE interactions SET dev=?", (os.stat("/").st_dev,))
                db.execute("INSERT INTO disposition_events VALUES(NULL,150,?,'purge',50,30,15)", (os.stat("/").st_dev,))
            base.update(open_unlinked=20, sqlite=1000)
            fs.f_bavail = 900
            event = fingerprint(policy, now=300)
            self.assertEqual(event["unexplained_bytes"], 105)
            self.assertEqual(event["signatures"][0]["cause"], "open_unlinked")
            self.assertEqual(event["signatures"][0]["schema"], "siso.bloat.v1")
            fs.f_bavail = 800
            base["open_unlinked"] += 1
            self.assertEqual(fingerprint(policy, now=600)["signatures"], [])
        with t.connect("one") as db:
            self.assertEqual(db.execute("SELECT occurrences FROM bloat_signatures").fetchone()[0], 2)

    def test_watch_generation_pack_and_log(self):
        for name in ("x.db", "x.db-wal", "x.db.4", "tmp_pack_X", "a.log"):
            (self.root / name).write_bytes(os.urandom(8192))
        with patch("disk_os.fingerprint._probe", return_value=""):
            report = counters(Policy(scan_roots=(str(self.root),)), str(self.root), self.root.stat().st_dev)
        self.assertGreater(report["sqlite"], report["logs"])
        self.assertGreater(report["git_tmp_pack"], 0)
