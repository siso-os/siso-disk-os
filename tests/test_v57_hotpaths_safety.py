"""Regression tests for hot-path and safety hardening (leases, reapers, scanner, fs_ops, apfs, finished)."""
from __future__ import annotations

import os
import plistlib
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from disk_os import apfs, finished, fs_ops, reapers, scanner
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _write(path: str, data: bytes = b"x") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


class LeaseReadOnlyHotPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.db_path = os.path.join(self.tmp, "state.sqlite")
        self.store = LeaseStore(self.db_path, os.path.join(self.tmp, "ledger"))

    def test_active_paths_missing_db_returns_empty_set(self) -> None:
        os.unlink(self.db_path)
        self.assertEqual(self.store.active_paths(), set())
        self.assertFalse(os.path.exists(self.db_path))
        self.assertEqual(self.store.active_owners_for_path(self.tmp), [])

    def test_active_paths_matches_live_owner_semantics_read_only(self) -> None:
        live_pid_dir = os.path.join(self.tmp, "live_pid")
        live_ttl_dir = os.path.join(self.tmp, "live_ttl")
        expired_dir = os.path.join(self.tmp, "expired")
        dead_pid_dir = os.path.join(self.tmp, "dead_pid")
        settled_dir = os.path.join(self.tmp, "settled")
        unleased_dir = os.path.join(self.tmp, "unleased")
        for d in (live_pid_dir, live_ttl_dir, expired_dir, dead_pid_dir, settled_dir, unleased_dir):
            os.makedirs(d)

        self.store.acquire(live_pid_dir, "agent", "a1", ttl_s=3600, pid=os.getpid())
        self.store.acquire(live_ttl_dir, "agent", "a2", ttl_s=3600, pid=None)
        exp_tok = self.store.acquire(expired_dir, "agent", "a3", ttl_s=1, pid=None)["token"]
        dead = subprocess.Popen(["true"])
        dead.wait()
        self.store.acquire(dead_pid_dir, "agent", "a4", ttl_s=3600, pid=dead.pid)
        settle_tok = self.store.acquire(settled_dir, "agent", "a5", ttl_s=3600, pid=None)["token"]
        self.store.settle(settle_tok)

        # Age the TTL-only lease past expiry directly in SQLite.
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            conn.execute("UPDATE leases SET heartbeat_at=? WHERE token=?", (int(time.time()) - 120, exp_tok))
        finally:
            conn.close()

        # Spy on sqlite3.connect to prove active_paths uses mode=ro URI and zero write locks/mutating PRAGMAs.
        real_connect = sqlite3.connect
        seen_uris: list[tuple[str, bool]] = []
        seen_sql: list[str] = []

        class SpyConn:
            def __init__(self, inner: sqlite3.Connection) -> None:
                self._inner = inner

            def execute(self, sql: str, *args):
                seen_sql.append(sql)
                return self._inner.execute(sql, *args)

            def close(self) -> None:
                self._inner.close()

        def spy_connect(target, *args, **kwargs):
            seen_uris.append((str(target), bool(kwargs.get("uri"))))
            return SpyConn(real_connect(target, *args, **kwargs))

        # Hold an active BEGIN IMMEDIATE write lock on another connection to prove no write contention.
        writer = real_connect(self.db_path, isolation_level=None)
        writer.execute("BEGIN IMMEDIATE")
        try:
            with mock.patch("disk_os.leases.sqlite3.connect", side_effect=spy_connect):
                active = self.store.active_paths()
                unleased_owners = self.store.active_owners_for_path(unleased_dir)
                live_owners = self.store.active_owners_for_path(live_pid_dir)
        finally:
            writer.execute("ROLLBACK")
            writer.close()

        self.assertEqual(active, {live_pid_dir, live_ttl_dir})
        self.assertEqual(unleased_owners, [])
        self.assertEqual(len(live_owners), 1)
        self.assertTrue(all(uri and "mode=ro" in target for target, uri in seen_uris), seen_uris)
        for sql in seen_sql:
            upper = sql.upper()
            self.assertNotIn("BEGIN IMMEDIATE", upper)
            self.assertNotIn("PRAGMA JOURNAL_MODE", upper)
            self.assertNotIn("UPDATE ", upper)

        # Stale rows still get reaped when active_owners_for_path runs on expired_dir.
        self.assertEqual(self.store.active_owners_for_path(expired_dir), [])
        conn = sqlite3.connect(self.db_path)
        try:
            active_flag = conn.execute("SELECT active FROM leases WHERE token=?", (exp_tok,)).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(active_flag, 0)


class ReaperDarwinSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.repo = os.path.join(self.tmp, "repos", "r")
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        self.pack = os.path.join(self.repo, ".git", "objects", "pack")
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledger"))
        self.policy = Policy(git_garbage_roots=(os.path.join(self.tmp, "repos"),), policy_source="test")
        old_ts = time.time() - 48 * 3600
        self.files: list[str] = []
        for i in range(10):
            p = os.path.join(self.pack, f"tmp_pack_{i}")
            _write(p, b"g" * 4096)
            os.utime(p, (old_ts, old_ts))
            self.files.append(p)

    def test_darwin_uses_single_lsof_snapshot_for_many_files(self) -> None:
        held = self.files[0]
        real_isdir = os.path.isdir

        def isdir_no_proc(path: str) -> bool:
            return False if path == "/proc" else real_isdir(path)

        lsof_out = f"p123\nf4\nn{held}\nf5\nn/some/other/file\n"
        fake_res = subprocess.CompletedProcess(["lsof"], 0, stdout=lsof_out, stderr="")
        with (
            mock.patch("disk_os.reapers.os.path.isdir", side_effect=isdir_no_proc),
            mock.patch("disk_os.reapers.subprocess.run", return_value=fake_res) as mrun,
        ):
            res = reapers.prune_git_garbage(self.policy, self.store, dry_run=False)

        self.assertEqual(mrun.call_count, 1, "must build one lsof snapshot instead of per-file lsof -t")
        self.assertEqual(res["removed_count"], 9)
        self.assertTrue(os.path.exists(held))
        self.assertTrue(any(h["path"] == held and h["reason"] == "open-by-process" for h in res["held"]))

    def test_darwin_lsof_failure_fails_closed(self) -> None:
        real_isdir = os.path.isdir

        def isdir_no_proc(path: str) -> bool:
            return False if path == "/proc" else real_isdir(path)

        failures = [
            mock.Mock(side_effect=subprocess.TimeoutExpired(["lsof"], 30.0)),
            mock.Mock(return_value=subprocess.CompletedProcess(["lsof"], 1, stdout="", stderr="err")),
            mock.Mock(return_value=subprocess.CompletedProcess(["lsof"], 0, stdout="p123\n", stderr="")),
        ]
        for fail_mock in failures:
            with (
                mock.patch("disk_os.reapers.os.path.isdir", side_effect=isdir_no_proc),
                mock.patch("disk_os.reapers.subprocess.run", fail_mock),
            ):
                res = reapers.prune_git_garbage(self.policy, self.store, dry_run=False)
            self.assertEqual(res["removed_count"], 0)
            self.assertTrue(all(os.path.exists(p) for p in self.files))
            self.assertTrue(all(h["reason"] == "open-probe-failed" for h in res["held"]))

    def test_caller_supplied_live_paths_skips_probe(self) -> None:
        held = self.files[1]
        with mock.patch("disk_os.reapers.subprocess.run") as mrun:
            res = reapers.prune_git_garbage(self.policy, self.store, dry_run=False, live_paths={held})
        mrun.assert_not_called()
        self.assertEqual(res["removed_count"], 9)
        self.assertTrue(os.path.exists(held))


class ScannerHotPathSafetyTests(unittest.TestCase):
    def test_estimate_hibernatable_bytes_bisect_equivalence_and_speed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = os.path.realpath(tmp)
            _write(os.path.join(wt, "dist", "bundle.js"), b"a" * 100)
            _write(os.path.join(wt, "dist-extra", "keep.js"), b"b" * 200)
            _write(os.path.join(wt, "pkg", "build", "gen.o"), b"c" * 300)
            _write(os.path.join(wt, "pkg2", "build", "tracked.o"), b"d" * 400)
            tracked = {f"src/mod_{i}/file_{j}.py" for i in range(200) for j in range(100)}
            tracked.add("pkg2/build/tracked.o")
            tracked.add("dist-extra/keep.js")
            t0 = time.monotonic()
            reclaim = scanner.estimate_hibernatable_bytes(wt, ("dist", "build"), tracked, budget_s=2.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(reclaim, 400)  # dist (100) + pkg/build (300); pkg2/build blocked by tracked file
            self.assertLess(elapsed, 2.0)

    def test_discover_live_proc_paths_strict_raises_on_darwin_failures(self) -> None:
        real_isdir = os.path.isdir

        def isdir_no_proc(path: str) -> bool:
            return False if path == "/proc" else real_isdir(path)

        with (
            mock.patch("disk_os.scanner.os.path.isdir", side_effect=isdir_no_proc),
            mock.patch("disk_os.scanner.subprocess.check_output", side_effect=subprocess.TimeoutExpired(["lsof"], 5.0)),
        ):
            with self.assertRaises(scanner.ProbeError):
                scanner.discover_live_proc_paths(strict=True)
            paths, errors = scanner.discover_live_proc_paths_checked()
            self.assertEqual(paths, set())
            self.assertEqual(len(errors), 2)
            with self.assertLogs("disk_os.scanner", level="WARNING"):
                self.assertEqual(scanner.discover_live_proc_paths(strict=False), set())

    def test_discover_live_proc_paths_strict_raises_on_empty_lsof(self) -> None:
        real_isdir = os.path.isdir

        def isdir_no_proc(path: str) -> bool:
            return False if path == "/proc" else real_isdir(path)

        def fake_check_output(cmd, *args, **kwargs):
            if "lsof" in cmd[0]:
                return "p123\n"
            return "123 1 /bin/sh\n"

        with (
            mock.patch("disk_os.scanner.os.path.isdir", side_effect=isdir_no_proc),
            mock.patch("disk_os.scanner.subprocess.check_output", side_effect=fake_check_output),
        ):
            with self.assertRaises(scanner.ProbeError) as ctx:
                scanner.discover_live_proc_paths(strict=True)
            self.assertIn("lsof:empty", str(ctx.exception))

    def test_discover_live_proc_paths_strict_raises_on_empty_linux_proc(self) -> None:
        with (
            mock.patch("disk_os.scanner.os.path.isdir", return_value=True),
            mock.patch("disk_os.scanner.glob.glob", return_value=[]),
        ):
            with self.assertRaises(scanner.ProbeError):
                scanner.discover_live_proc_paths(strict=True)

    def test_external_volumes_never_trigger_exists_or_realpath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unit_dir = os.path.join(tmp, "Library", "LaunchAgents")
            os.makedirs(unit_dir)
            plist = os.path.join(unit_dir, "sample.plist")
            _write(plist, b"<string>/Volumes/ExternalDrive/app</string><string>/var/tmp/local_app</string>")

            real_exists = os.path.exists
            real_realpath = os.path.realpath
            checked_exists: list[str] = []
            checked_real: list[str] = []

            def spy_exists(p: str) -> bool:
                checked_exists.append(p)
                return real_exists(p)

            def spy_realpath(p: str) -> str:
                checked_real.append(p)
                return real_realpath(p)

            with (
                mock.patch("disk_os.scanner.os.path.exists", side_effect=spy_exists),
                mock.patch("disk_os.scanner.os.path.realpath", side_effect=spy_realpath),
            ):
                refs = scanner.discover_service_referenced_paths(home_dir=tmp)
                argv_refs = scanner._darwin_argv_paths("42 1 /bin/tool /Volumes/ExternalDrive/data /Users/user/proj", "/Users/user", set())

            self.assertIn("/Volumes/ExternalDrive/app", refs)
            self.assertIn("/var/tmp/local_app", refs)
            self.assertIn("/Users/user/proj", argv_refs)
            self.assertFalse(any(p.startswith("/Volumes") for p in checked_exists), checked_exists)
            self.assertFalse(any(p.startswith("/Volumes") for p in checked_real), checked_real)


class FsOpsTimeoutTests(unittest.TestCase):
    def test_ensure_fs_helper_uses_compile_timeout_and_cleans_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {"XDG_CACHE_HOME": tmp}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(fs_ops, "_HELPER_CACHE", None),
                mock.patch("disk_os.fs_ops.sys.platform", "linux"),
                mock.patch("disk_os.fs_ops.shutil.which", return_value="/usr/bin/cc"),
                mock.patch("disk_os.fs_ops.subprocess.run", side_effect=subprocess.TimeoutExpired(["cc"], 30.0)) as mrun,
            ):
                with self.assertRaises(fs_ops.FsOpError) as ctx:
                    fs_ops.ensure_fs_helper()
            self.assertEqual(ctx.exception.exit_code, 2)
            self.assertEqual(mrun.call_args.kwargs["timeout"], fs_ops.COMPILE_TIMEOUT_S)
            self.assertEqual(fs_ops.COMPILE_TIMEOUT_S, 30.0)
            bin_dir = os.path.join(tmp, "siso-disk", "bin")
            self.assertEqual(os.listdir(bin_dir), [])

    def test_run_helper_uses_default_and_custom_timeout(self) -> None:
        ok_proc = subprocess.CompletedProcess(["helper"], 0, stdout='{"ok": true}', stderr="")
        with (
            mock.patch("disk_os.fs_ops.ensure_fs_helper", return_value="/fake/helper"),
            mock.patch("disk_os.fs_ops.subprocess.run", return_value=ok_proc) as mrun,
        ):
            self.assertEqual(fs_ops._run_helper(["statx", "/tmp"]), {"ok": True})
            self.assertEqual(mrun.call_args.kwargs["timeout"], 120.0)
            fs_ops._run_helper(["statx", "/tmp"], timeout=15.0)
            self.assertEqual(mrun.call_args.kwargs["timeout"], 15.0)

        with (
            mock.patch("disk_os.fs_ops.ensure_fs_helper", return_value="/fake/helper"),
            mock.patch("disk_os.fs_ops.subprocess.run", side_effect=subprocess.TimeoutExpired(["helper"], 12.0)),
        ):
            with self.assertRaises(fs_ops.FsOpError) as ctx:
                fs_ops._run_helper(["safe-rmdir-beneath", "/a", "b", "1", "2"], timeout=12.0)
            self.assertEqual(ctx.exception.exit_code, 124)


class ApfsZeroFreeTests(unittest.TestCase):
    def test_apfs_container_free_zero_does_not_fall_back_to_statvfs(self) -> None:
        fake_st = os.statvfs_result((4096, 4096, 1000, 500, 500, 100, 50, 50, 0, 255))
        payload = plistlib.dumps(
            {
                "VolumeUUID": "TEST-UUID-0000",
                "APFSContainerSize": 500_000_000_000,
                "APFSContainerFree": 0,
            }
        )
        fake_proc = subprocess.CompletedProcess(["diskutil"], 0, stdout=payload, stderr=b"")
        with (
            mock.patch("disk_os.apfs.os.statvfs", return_value=fake_st),
            mock.patch("disk_os.apfs.subprocess.run", return_value=fake_proc),
        ):
            health = apfs.ApfsEngine().fs_health("/")
        self.assertEqual(health.fs_uuid, "TEST-UUID-0000")
        self.assertEqual(health.device_bytes, 500_000_000_000)
        self.assertEqual(health.df_free_bytes, 0)
        self.assertEqual(health.unallocated_bytes, 0)
        self.assertEqual(health.allocated_bytes, 500_000_000_000)


class FinishedHotPathTests(unittest.TestCase):
    def test_under_indexed_paths_matches_linear_semantics(self) -> None:
        names = {"/tmp/wt/src/app.py", "/tmp/wt2/file.txt", "/tmp/exact"}
        idx = finished._IndexedPaths(names)
        for target, expected in (
            ("/tmp/wt", True),
            ("/tmp/wt/", True),
            ("/tmp/wt/src", True),
            ("/tmp/wt/src/app.py", True),
            ("/tmp/w", False),
            ("/tmp/wt2", True),
            ("/tmp/exact", True),
            ("/tmp/exact2", False),
            ("/other", False),
        ):
            self.assertEqual(finished._under(target, names), expected, target)
            self.assertEqual(finished._under(target, idx), expected, target)

        big = finished._IndexedPaths({f"/work/lane_{i}/sub/file_{j}.ts" for i in range(500) for j in range(10)})
        t0 = time.monotonic()
        hits = sum(finished._under(f"/work/lane_{i}", big) for i in range(1000))
        self.assertEqual(hits, 500)
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_copies_dedups_common_dir_without_rev_parse_per_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.realpath(tmp)
            main_a = os.path.join(root, "repo-a")
            os.makedirs(main_a)
            subprocess.run(["git", "init", "-q", "-b", "main", main_a], check=True)
            subprocess.run(["git", "-C", main_a, "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", main_a, "config", "user.name", "t"], check=True)
            _write(os.path.join(main_a, "a.txt"), b"a")
            subprocess.run(["git", "-C", main_a, "add", "."], check=True)
            subprocess.run(["git", "-C", main_a, "commit", "-qm", "init"], check=True)
            expected = {main_a}
            for i in range(5):
                wt = os.path.join(root, f"wt-{i}")
                subprocess.run(["git", "-C", main_a, "worktree", "add", "-q", "-b", f"b{i}", wt], check=True)
                expected.add(wt)

            real_git_run = finished.git_run
            rev_parse_calls: list[list[str]] = []

            def spy_git_run(repo, args, *a, **kw):
                if "rev-parse" in args:
                    rev_parse_calls.append(list(args))
                return real_git_run(repo, args, *a, **kw)

            with mock.patch("disk_os.finished.git_run", side_effect=spy_git_run):
                found = set(finished._copies((root,)))

            self.assertEqual(found, expected)
            self.assertEqual(rev_parse_calls, [], "linked worktrees should resolve commondir without git rev-parse")

    def test_copies_fallback_cache_does_not_collide_across_sibling_repos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.realpath(tmp)
            repo_a = os.path.join(root, "repo-a")
            repo_b = os.path.join(root, "repo-b")
            for r in (repo_a, repo_b):
                os.makedirs(r)
                subprocess.run(["git", "init", "-q", "-b", "main", r], check=True)
                subprocess.run(["git", "-C", r, "config", "user.email", "t@example.com"], check=True)
                subprocess.run(["git", "-C", r, "config", "user.name", "t"], check=True)
                _write(os.path.join(r, "f.txt"), b"x")
                subprocess.run(["git", "-C", r, "add", "."], check=True)
                subprocess.run(["git", "-C", r, "commit", "-qm", "init"], check=True)

            calls: list[str] = []
            real_git_run = finished.git_run

            def spy_git_run(repo, args, *a, **kw):
                if "--git-common-dir" in args:
                    calls.append(repo)
                return real_git_run(repo, args, *a, **kw)

            with (
                mock.patch("disk_os.finished._fast_git_common_dir", return_value=(None, None)),
                mock.patch("disk_os.finished.git_run", side_effect=spy_git_run),
            ):
                found = set(finished._copies((root,)))

            self.assertEqual(found, {repo_a, repo_b})
            self.assertEqual(set(calls), {repo_a, repo_b})

    def test_delete_dispatches_openat2_on_linux_and_posix_throttle_on_darwin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            aside = os.path.join(tmp, "wt.going-123")
            os.makedirs(aside)
            with (
                mock.patch("disk_os.finished.sys.platform", "linux"),
                mock.patch("disk_os.finished.safe_rmdir_beneath") as m_linux,
                mock.patch("disk_os.finished._posix_safe_rmdir_beneath") as m_posix,
                mock.patch("disk_os.finished.git_run", return_value=(0, b"", b"")),
            ):
                finished._delete(tmp, aside)
            m_linux.assert_called_once()
            m_posix.assert_not_called()

            with (
                mock.patch("disk_os.finished.sys.platform", "darwin"),
                mock.patch("disk_os.finished.safe_rmdir_beneath") as m_linux,
                mock.patch("disk_os.finished._posix_safe_rmdir_beneath") as m_posix,
                mock.patch("disk_os.finished.git_run", return_value=(0, b"", b"")),
            ):
                finished._delete(tmp, aside)
            m_posix.assert_called_once()
            m_linux.assert_not_called()

    def test_in_use_linux_strict_and_sweep_aborts_on_probe_error(self) -> None:
        with (
            mock.patch("disk_os.finished.os.path.isdir", return_value=True),
            mock.patch("disk_os.finished.discover_live_proc_paths", side_effect=scanner.ProbeError("proc empty")) as m_disc,
        ):
            with self.assertRaises(scanner.ProbeError):
                finished.in_use()
            m_disc.assert_called_once_with(strict=True)

        with tempfile.TemporaryDirectory() as tmp:
            store = LeaseStore(os.path.join(tmp, "state.sqlite"), os.path.join(tmp, "ledger"))
            policy = Policy(worktree_roots=(tmp,), policy_source="test", finished_copies={"landed_hours": 6})
            with (
                mock.patch("disk_os.finished.open_sessions", return_value=set()),
                mock.patch("disk_os.finished.discover_service_referenced_paths", return_value=set()),
                mock.patch("disk_os.finished.in_use", side_effect=scanner.ProbeError("lsof failed")),
            ):
                out = finished.sweep(policy, store, apply=True)
            self.assertIn("error", out)
            self.assertEqual(out["removed"], [])


if __name__ == "__main__":
    unittest.main()
