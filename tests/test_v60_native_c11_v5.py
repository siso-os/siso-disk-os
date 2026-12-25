"""Disk OS v5 (C11 native engine) verification suite.

Covers:
- All C11 v5 subcommands: capacity, live-procs, tmp-scan, fingerprint, git-scan, region-sizes
- native_fast.py wrappers & SISO_DISK_NATIVE_DISABLE=1 (plus legacy disable vars) parity fallback
- CLOCK_MONOTONIC deadline / --budget-ms & walk guard semantics (space_fell, mem_limit_exceeded)
- Lazy bin/siso-disk fast-path & disk_os.cli lazy module loading
- Per-phase autopilot locks (run.lock + heavy.lock, dry-run lock-free)
- MIT OSS public-mirror hygiene (zero personal/private identifiers)
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from disk_os import (
    autopilot,
    claims,
    cli,
    fingerprint,
    native_fast,
    policy as policy_mod,
    pressure,
    scanner,
    sight,
    tmpwatch,
)
from disk_os.leases import LeaseStore

PKG_ROOT = Path(__file__).resolve().parent.parent


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Example Developer",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Example Developer",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _make_git_repo(path: str, remote_url: str = "https://github.com/example/project-a.git") -> None:
    os.makedirs(path, exist_ok=True)
    env = _git_env()
    subprocess.run(["git", "init", "-q", "-b", "main", path], check=True, env=env)
    if remote_url:
        subprocess.run(["git", "-C", path, "remote", "add", "origin", remote_url], check=True, env=env)
    with open(os.path.join(path, "README.md"), "w", encoding="utf-8") as fh:
        fh.write("example repo\n")
    subprocess.run(["git", "-C", path, "add", "README.md"], check=True, env=env)
    subprocess.run(["git", "-C", path, "commit", "-q", "-m", "initial commit"], check=True, env=env)


def _has_c_compiler() -> bool:
    return bool(shutil.which("cc") or shutil.which("clang") or shutil.which("gcc"))


class TestV60NativeSubcommands(unittest.TestCase):
    def setUp(self) -> None:
        if not _has_c_compiler():
            self.skipTest("no C compiler available")
        self.tmp = tempfile.mkdtemp(prefix="diskos_v60_native_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_capacity_subcommand_and_wrapper(self) -> None:
        state_home = os.path.join(self.tmp, "state")
        claims_dir = os.path.join(state_home, "siso-disk", "claims-v1")

        # Unsampled probe (cpu_sample_ms=0) with live claim
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": state_home}):
            with claims.pool(write=True) as state:
                fd = state.claim(
                    jobs=2,
                    disk=512 * 1024 * 1024,
                    ram=256 * 1024 * 1024,
                    floor=1024 * 1024 * 1024,
                    millicores=1500,
                )
            try:
                cap0 = native_fast.native_capacity(
                    path=self.tmp,
                    cpu_sample_ms=0,
                    claims_dir=claims_dir,
                    tmpfs_paths=["/tmp"] if sys.platform.startswith("linux") else None,
                )
            finally:
                os.close(fd)

        self.assertIsNotNone(cap0)
        assert cap0 is not None
        self.assertIn(cap0.get("os"), ("linux", "darwin"))
        self.assertGreater(int(cap0["disk"]["total_bytes"]), 0)
        self.assertGreaterEqual(int(cap0["disk"]["free_bytes"]), 0)
        self.assertEqual(cap0["memory"]["status"], "ok")
        self.assertGreater(int(cap0["memory"]["mem_total_bytes"]), 0)
        self.assertFalse(cap0["cpu"]["sampled"])
        self.assertEqual(cap0["cpu"]["status"], "unknown")
        self.assertTrue(cap0["claims"]["present"])
        self.assertEqual(cap0["claims"]["batches"], 1)
        self.assertEqual(cap0["claims"]["jobs"], 2)
        self.assertEqual(cap0["claims"]["millicores"], 1500)

        # Sampled probe (cpu_sample_ms=80) populates cores_total & cores_idle + status == "ok"
        cap1 = native_fast.native_capacity(path=self.tmp, cpu_sample_ms=80)
        self.assertIsNotNone(cap1)
        assert cap1 is not None
        self.assertTrue(cap1["cpu"]["sampled"])
        self.assertEqual(cap1["cpu"]["status"], "ok")
        self.assertGreater(float(cap1["cpu"]["cores_total"]), 0.0)
        self.assertGreaterEqual(float(cap1["cpu"]["cores_idle"]), 0.0)

    def test_02_live_procs_subcommand_and_wrapper(self) -> None:
        held_file = os.path.join(self.tmp, "held-by-child.dat")
        unlinked_file = os.path.join(self.tmp, "deleted-open.dat")
        with open(held_file, "wb") as fh:
            fh.write(b"h" * 8192)
        with open(unlinked_file, "wb") as fh:
            fh.write(b"u" * 65536)

        holder_code = (
            "import os, sys, time\n"
            "f1 = open(sys.argv[1], 'rb')\n"
            "f2 = open(sys.argv[2], 'rb')\n"
            "os.unlink(sys.argv[2])\n"
            "print('READY', flush=True)\n"
            "sys.stdin.readline()\n"
            "f1.close(); f2.close()\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", holder_code, held_file, unlinked_file],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            assert proc.stdout is not None
            ready = proc.stdout.readline().strip()
            self.assertEqual(ready, "READY")

            res = native_fast.native_live_procs(
                include_fds=True,
                include_maps=True,
                map_prefixes=(self.tmp,),
                include_argv=True,
                include_unlinked=True,
                include_browsers=True,
                exclude_self_pid=os.getpid(),
                budget_ms=2500,
            )
        finally:
            if proc.stdin is not None:
                try:
                    proc.stdin.write("done\n")
                    proc.stdin.flush()
                    proc.stdin.close()
                except OSError:
                    pass
            if proc.stdout is not None:
                proc.stdout.close()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)

        self.assertIsNotNone(res)
        assert res is not None
        self.assertTrue(res["ok"])
        self.assertFalse(res["truncated"])
        self.assertGreater(int(res["pids_scanned"]), 0)
        self.assertIsInstance(res["browser_starts"], list)
        self.assertIsInstance(res["browser_running"], bool)
        real_held = os.path.realpath(held_file)
        self.assertIn(real_held, res["paths"])
        if sys.platform.startswith("linux"):
            self.assertTrue(
                any(
                    int(u.get("pid", 0)) == proc.pid and int(u.get("size_bytes", 0)) >= 65536
                    for u in res.get("open_unlinked", [])
                ),
                f"expected unlinked fd for child pid {proc.pid}: {res.get('open_unlinked')}",
            )

    def test_03_tmp_scan_subcommand_and_wrapper(self) -> None:
        root = os.path.join(self.tmp, "tmproot")
        os.makedirs(root)

        # 1) Clean dir with regenerable subdir + loose file
        d_clean = os.path.join(root, "fixture-clean")
        os.makedirs(os.path.join(d_clean, "node_modules"))
        with open(os.path.join(d_clean, "node_modules", "dep.js"), "wb") as fh:
            fh.write(b"x" * 2048)
        with open(os.path.join(d_clean, "note.txt"), "wb") as fh:
            fh.write(b"hello")

        # 2) Dir with sensitive .env file
        d_secret = os.path.join(root, "fixture-secret")
        os.makedirs(d_secret)
        with open(os.path.join(d_secret, ".env"), "w", encoding="utf-8") as fh:
            fh.write("TOKEN=placeholder\n")

        # 3) Dir containing a git repo
        d_repo = os.path.join(root, "fixture-repo")
        _make_git_repo(os.path.join(d_repo, "project-a"))

        # 4) Dir containing a live PID marker
        d_live = os.path.join(root, "fixture-live-pid")
        os.makedirs(d_live)
        with open(os.path.join(d_live, "postmaster.pid"), "w", encoding="utf-8") as fh:
            fh.write(f"{os.getpid()}\n")

        # 5) Dir hitting max_loose_files cap
        d_many = os.path.join(root, "fixture-many")
        os.makedirs(d_many)
        for idx in range(12):
            with open(os.path.join(d_many, f"f_{idx}.txt"), "w", encoding="utf-8") as fh:
                fh.write("a")

        res = native_fast.native_tmp_scan(
            root,
            entry_names=["fixture-clean", "fixture-secret", "fixture-repo", "fixture-live-pid", "fixture-many"],
            regenerable=("node_modules",),
            check_pid_markers=True,
            threads=2,
            budget_ms=2500,
            max_loose_files=5,
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res["truncated"])
        by_name = {e["name"]: e for e in res["entries"]}
        self.assertEqual(set(by_name.keys()), {"fixture-clean", "fixture-secret", "fixture-repo", "fixture-live-pid", "fixture-many"})

        self.assertIsNone(by_name["fixture-clean"]["hold"])
        self.assertGreaterEqual(int(by_name["fixture-clean"]["bytes"]), 2053)
        self.assertEqual(len(by_name["fixture-clean"]["loose_files"]), 1)

        self.assertIsNotNone(by_name["fixture-secret"]["hold"])
        self.assertTrue(str(by_name["fixture-secret"]["hold"]).startswith("sensitive-file:"))

        self.assertEqual(len(by_name["fixture-repo"]["repos"]), 1)
        self.assertTrue(by_name["fixture-live-pid"]["live_pid_marker"])
        self.assertEqual(by_name["fixture-live-pid"]["hold"], "live-owner-or-pg")
        self.assertTrue(by_name["fixture-many"]["loose_files_capped"])

        # Auto-listing mode (entry_names=None) should also discover entries owned by current UID
        auto_res = native_fast.native_tmp_scan(root, entry_names=None, threads=2, budget_ms=2500)
        self.assertIsNotNone(auto_res)
        assert auto_res is not None
        self.assertGreaterEqual(len(auto_res["entries"]), 5)

    def test_04_fingerprint_subcommand_and_wrapper(self) -> None:
        wt_root = os.path.join(self.tmp, "worktrees")
        scan_root = os.path.join(self.tmp, "workspace")
        sacred_dir = os.path.join(scan_root, "sacred-vault")
        pack_dir = os.path.join(scan_root, "repo-a", ".git", "objects", "pack")
        os.makedirs(wt_root)
        os.makedirs(sacred_dir)
        os.makedirs(pack_dir)

        db_path = os.path.join(self.tmp, "watch.sqlite")
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
            conn.executemany("INSERT INTO items(val) VALUES (?)", [("x" * 1024,) for _ in range(30)])
            conn.commit()
        finally:
            conn.close()

        with open(os.path.join(pack_dir, "tmp_pack_abcdef01"), "wb") as fh:
            fh.write(b"p" * 32768)
        with open(os.path.join(wt_root, "artifact.bin"), "wb") as fh:
            fh.write(b"w" * 16384)
        with open(os.path.join(scan_root, "runner.log"), "wb") as fh:
            fh.write(b"l" * 12288)
        with open(os.path.join(sacred_dir, "ignored.log"), "wb") as fh:
            fh.write(b"s" * 40960)

        fp = native_fast.native_fingerprint(
            path=self.tmp,
            watches=[db_path],
            worktree_roots=[wt_root],
            roots=[scan_root],
            sacred=[sacred_dir],
            threads=2,
            budget_ms=1500,
        )
        self.assertIsNotNone(fp)
        assert fp is not None
        self.assertEqual(int(fp["dev"]), os.stat(self.tmp).st_dev)
        self.assertFalse(fp["walk_incomplete"])
        c = fp["counters"]
        self.assertGreater(int(c["sqlite"]), 0)
        self.assertGreater(int(c["git_tmp_pack"]), 0)
        self.assertGreater(int(c["worktrees"]), 0)
        self.assertGreater(int(c["logs"]), 0)
        # Sacred directory logs must be excluded
        self.assertLess(int(c["logs"]), 40960)

    def test_05_git_scan_subcommand_and_wrapper(self) -> None:
        roots_dir = os.path.join(self.tmp, "repos")
        bare_remote = os.path.join(roots_dir, "origin.git")
        main_repo = os.path.join(roots_dir, "project-a")
        wt_repo = os.path.join(roots_dir, "project-a-wt")
        skipped_repo = os.path.join(roots_dir, "node_modules", "ignored-repo")

        env = _git_env()
        subprocess.run(["git", "init", "--bare", "-q", bare_remote], check=True, env=env)
        _make_git_repo(main_repo, bare_remote)
        subprocess.run(["git", "-C", main_repo, "push", "-q", "-u", "origin", "main"], check=True, env=env)
        subprocess.run(["git", "-C", main_repo, "worktree", "add", "-q", "-b", "feat/demo", wt_repo], check=True, env=env)
        with open(os.path.join(wt_repo, "extra.txt"), "w", encoding="utf-8") as fh:
            fh.write("local worktree change\n")
        subprocess.run(["git", "-C", wt_repo, "add", "extra.txt"], check=True, env=env)
        subprocess.run(["git", "-C", wt_repo, "commit", "-q", "-m", "unpushed commit"], check=True, env=env)
        _make_git_repo(skipped_repo, "")

        gs = native_fast.native_git_scan(
            [roots_dir],
            max_depth=3,
            threads=2,
            budget_ms=2500,
            skip_dirs=("node_modules",),
            include_bare=True,
            include_loose_count=True,
            include_activity=True,
        )
        self.assertIsNotNone(gs)
        assert gs is not None
        self.assertFalse(gs["truncated"])
        by_path = {os.path.realpath(r["path"]): r for r in gs["repos"]}
        self.assertIn(os.path.realpath(bare_remote), by_path)
        self.assertIn(os.path.realpath(main_repo), by_path)
        self.assertIn(os.path.realpath(wt_repo), by_path)
        self.assertNotIn(os.path.realpath(skipped_repo), by_path)

        self.assertTrue(by_path[os.path.realpath(bare_remote)].get("is_bare"))
        self.assertTrue(by_path[os.path.realpath(main_repo)].get("head_pushed_hint"))
        self.assertTrue(by_path[os.path.realpath(wt_repo)].get("is_worktree"))
        self.assertFalse(by_path[os.path.realpath(wt_repo)].get("head_pushed_hint"))
        self.assertGreater(int(by_path[os.path.realpath(wt_repo)].get("activity_mtime_ns") or 0), 0)
        self.assertIsNotNone(by_path[os.path.realpath(wt_repo)].get("loose_object_count"))

    def test_06_region_sizes_subcommand_and_wrapper(self) -> None:
        r1 = os.path.join(self.tmp, "region-one")
        r2 = os.path.join(self.tmp, "region-two")
        os.makedirs(r1)
        os.makedirs(r2)
        f1 = os.path.join(r1, "a.bin")
        with open(f1, "wb") as fh:
            fh.write(b"a" * (64 * 1024))
        os.link(f1, os.path.join(r1, "a-hardlink.bin"))
        with open(os.path.join(r2, "b.bin"), "wb") as fh:
            fh.write(b"b" * (32 * 1024))

        rs = native_fast.native_region_sizes(
            [r1, r2],
            budget_per_region_ms=500,
            total_budget_ms=2000,
            threads=2,
        )
        self.assertIsNotNone(rs)
        assert rs is not None
        self.assertFalse(rs["truncated"])
        self.assertEqual(len(rs["regions"]), 2)
        by_path = {os.path.realpath(r["path"]): r for r in rs["regions"]}
        self.assertGreater(int(by_path[os.path.realpath(r1)]["bytes"]), 0)
        self.assertGreater(int(by_path[os.path.realpath(r2)]["bytes"]), 0)
        self.assertFalse(by_path[os.path.realpath(r1)]["truncated"])


class TestV60DisableFallbackAndParity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v60_parity_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_07_disable_env_vars_and_python_parity(self) -> None:
        for env_var in ("SISO_DISK_NATIVE_DISABLE", "SISO_NATIVE_DISABLE", "SISO_DISK_NO_NATIVE"):
            with mock.patch.dict(os.environ, {env_var: "1"}):
                self.assertTrue(native_fast.is_native_disabled(), env_var)
                self.assertIsNone(native_fast.ensure_native_bin(), env_var)
                self.assertIsNone(native_fast.native_capacity(path=self.tmp), env_var)
                self.assertIsNone(native_fast.native_live_procs(), env_var)
                self.assertIsNone(native_fast.native_tmp_scan(self.tmp), env_var)
                self.assertIsNone(native_fast.native_fingerprint(path=self.tmp), env_var)
                self.assertIsNone(native_fast.native_git_scan([self.tmp]), env_var)
                self.assertIsNone(native_fast.native_region_sizes([self.tmp]), env_var)
                self.assertIsNone(native_fast.native_fast_audit(), env_var)

        if not _has_c_compiler():
            self.skipTest("no C compiler available for native parity comparison")

        # 1) Memory parity
        clean_env = {
            "SISO_DISK_NATIVE_DISABLE": "0",
            "SISO_NATIVE_DISABLE": "0",
            "SISO_DISK_NO_NATIVE": "0",
        }
        with mock.patch.dict(os.environ, clean_env):
            mem_native = pressure.collect_memory()
        with mock.patch.dict(os.environ, {"SISO_DISK_NATIVE_DISABLE": "1"}):
            mem_py = pressure.collect_memory()
        self.assertEqual(mem_native["status"], mem_py["status"])
        self.assertEqual(mem_native["mem_total_bytes"], mem_py["mem_total_bytes"])

        # 2) Fingerprint & git-scan worktree discovery parity
        wt_root = os.path.join(self.tmp, "worktrees")
        main_repo = os.path.join(self.tmp, "origin-repo")
        wt_a = os.path.join(wt_root, "lane-a")
        _make_git_repo(main_repo)
        subprocess.run(["git", "-C", main_repo, "worktree", "add", "-q", "-b", "feat/a", wt_a], check=True)
        pack_dir = os.path.join(main_repo, ".git", "objects", "pack")
        os.makedirs(pack_dir, exist_ok=True)
        with open(os.path.join(pack_dir, "tmp_pack_parity1"), "wb") as fh:
            fh.write(b"p" * 16384)
        with open(os.path.join(wt_a, "build.log"), "wb") as fh:
            fh.write(b"l" * 8192)

        pol_path = os.path.join(self.tmp, "policy.json")
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "worktree_roots": [wt_root],
                    "git_garbage_roots": [main_repo],
                    "scan_roots": [wt_root],
                },
                fh,
            )
        pol = policy_mod.Policy.load(pol_path)
        dev = os.stat(self.tmp).st_dev

        with mock.patch.dict(os.environ, clean_env):
            wts_native = sorted(os.path.realpath(p) for p in scanner.discover_worktrees(pol.worktree_roots))
            fp_native = fingerprint.counters(pol, self.tmp, dev)
        with mock.patch.dict(os.environ, {"SISO_DISK_NATIVE_DISABLE": "1"}):
            wts_py = sorted(os.path.realpath(p) for p in scanner.discover_worktrees(pol.worktree_roots))
            fp_py = fingerprint.counters(pol, self.tmp, dev)

        self.assertEqual(wts_native, wts_py)
        self.assertEqual(set(fp_native.keys()), set(fp_py.keys()))
        self.assertEqual(fp_native["git_tmp_pack"], fp_py["git_tmp_pack"])
        self.assertGreater(int(fp_native["git_tmp_pack"]), 0)
        self.assertGreater(int(fp_native["logs"]), 0)
        self.assertEqual(fp_native["logs"], fp_py["logs"])

        # 3) tmpwatch sweep parity (dry-run preview)
        troot = os.path.join(self.tmp, "tmp-parity")
        os.makedirs(troot)
        old_dir = os.path.join(troot, "fixture-old-123456")
        os.makedirs(old_dir)
        with open(os.path.join(old_dir, "data.txt"), "w", encoding="utf-8") as fh:
            fh.write("payload")
        old_ts = time.time() - 96 * 3600
        os.utime(os.path.join(old_dir, "data.txt"), (old_ts, old_ts))
        os.utime(old_dir, (old_ts, old_ts))

        tpol_path = os.path.join(self.tmp, "tpol.json")
        with open(tpol_path, "w", encoding="utf-8") as fh:
            json.dump({"tmp_roots": [troot], "tmp_classes": {"fixture": ["fixture-old-"]}}, fh)
        tpol = policy_mod.Policy.load(tpol_path)
        store = LeaseStore(os.path.join(self.tmp, "state.sqlite"))

        with mock.patch.dict(os.environ, clean_env):
            sw_native = tmpwatch.sweep_tmp(tpol, store, apply=False, preview=True)
        with mock.patch.dict(os.environ, {"SISO_DISK_NATIVE_DISABLE": "1"}):
            sw_py = tmpwatch.sweep_tmp(tpol, store, apply=False, preview=True)

        self.assertEqual(len(sw_native["reaped"]), len(sw_py["reaped"]))
        self.assertEqual(sw_native["held_reasons"], sw_py["held_reasons"])

        # 4) CLI fast-audit works both native and with SISO_DISK_NATIVE_DISABLE=1
        buf_nat = io.StringIO()
        with mock.patch.dict(os.environ, clean_env), contextlib.redirect_stdout(buf_nat):
            rc_nat = cli.main(["fast-audit", "--roots", self.tmp, "--json"])
        self.assertEqual(rc_nat, 0, buf_nat.getvalue())
        env_nat = json.loads(buf_nat.getvalue())
        self.assertTrue(env_nat["ok"])
        self.assertIn("df", env_nat["data"])

        buf_py = io.StringIO()
        with mock.patch.dict(os.environ, {"SISO_DISK_NATIVE_DISABLE": "1"}), contextlib.redirect_stdout(buf_py):
            rc_py = cli.main(["fast-audit", "--roots", self.tmp, "--json"])
        self.assertEqual(rc_py, 0, buf_py.getvalue())
        env_py = json.loads(buf_py.getvalue())
        self.assertTrue(env_py["ok"])
        self.assertEqual(env_py["data"].get("source"), "python-fallback")
        self.assertIn("df", env_py["data"])


class TestV60MonotonicBudgetDeadlines(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v60_budget_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_08_budget_ms_and_walk_guards(self) -> None:
        # Unit test sight._translate_native_walk guard translation (no compiler needed)
        with self.assertRaises(sight.SpaceFell):
            sight._translate_native_walk({"space_fell": True, "regions": []}, self.tmp, 10 * 1024**3)
        with self.assertRaises(OSError) as cm:
            sight._translate_native_walk({"mem_limit_exceeded": True, "regions": []}, self.tmp, None)
        self.assertEqual(cm.exception.errno, errno.ENOMEM)

        if not _has_c_compiler():
            self.skipTest("no C compiler available")

        # Populate moderate tree to exercise CLOCK_MONOTONIC deadline ticking
        tree_root = os.path.join(self.tmp, "tree")
        for d in range(20):
            sub = os.path.join(tree_root, f"dir_{d:02d}")
            os.makedirs(sub)
            for f in range(40):
                with open(os.path.join(sub, f"file_{f:02d}.dat"), "wb") as fh:
                    fh.write(b"0" * 64)

        t0 = time.monotonic()
        rs_tight = native_fast.native_region_sizes(
            [tree_root],
            budget_per_region_ms=1,
            total_budget_ms=1,
            threads=2,
        )
        elapsed_tight = time.monotonic() - t0
        self.assertIsNotNone(rs_tight)
        assert rs_tight is not None
        self.assertLess(elapsed_tight, 2.0)
        self.assertIsInstance(rs_tight["truncated"], bool)

        # Unlimited budget (--budget-ms 0) completes with truncated == False
        rs_unlim = native_fast.native_region_sizes(
            [tree_root],
            budget_per_region_ms=0,
            total_budget_ms=0,
            threads=2,
        )
        self.assertIsNotNone(rs_unlim)
        assert rs_unlim is not None
        self.assertFalse(rs_unlim["truncated"])
        self.assertEqual(int(rs_unlim["regions"][0]["files"]), 800)

        # Tight budget on walk, tmp-scan, fingerprint, live-procs, git-scan all return bounded JSON cleanly
        for name, res in (
            ("walk", native_fast.native_walk(tree_root, depth=4, least=0, threads=2, budget_ms=1)),
            ("tmp-scan", native_fast.native_tmp_scan(tree_root, threads=2, budget_ms=1)),
            ("fingerprint", native_fast.native_fingerprint(path=tree_root, roots=[tree_root], threads=2, budget_ms=1)),
            ("live-procs", native_fast.native_live_procs(include_fds=True, budget_ms=1)),
            ("git-scan", native_fast.native_git_scan([tree_root], max_depth=3, threads=2, budget_ms=1)),
        ):
            self.assertIsNotNone(res, f"{name} returned None under 1ms budget")
            assert isinstance(res, dict)
            self.assertIn("elapsed_ms", res, name)

        # Walk --stop-below-free triggers space_fell immediately when threshold exceeds free bytes
        huge_free = 10**18
        w_fell = native_fast.native_walk(tree_root, depth=2, least=0, threads=1, stop_below_free=huge_free)
        self.assertIsNotNone(w_fell)
        assert w_fell is not None
        self.assertTrue(w_fell.get("space_fell"))


class TestV60LazyDispatchAndPerPhaseLocks(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="diskos_v60_dispatch_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_09_lazy_bin_and_cli_imports(self) -> None:
        bin_path = str(PKG_ROOT / "bin" / "siso-disk")

        # 1) Importing disk_os.cli must NOT eagerly import heavy sibling modules
        probe_cli = (
            "import json, sys\n"
            "import disk_os.cli\n"
            "heavy = ['disk_os.autopilot', 'disk_os.atlas', 'disk_os.core_reset', 'disk_os.scanner', 'disk_os.tiering']\n"
            "loaded = [m for m in heavy if m in sys.modules]\n"
            "print(json.dumps({'loaded': loaded}))\n"
        )
        p1 = subprocess.run(
            [sys.executable, "-c", probe_cli],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(PKG_ROOT)},
            timeout=10.0,
            check=True,
        )
        self.assertEqual(json.loads(p1.stdout)["loaded"], [])

        # 2) bin/siso-disk fast-path for capacity --no-cpu --json skips disk_os.cli and autopilot
        probe_fast = (
            "import contextlib, io, json, runpy, sys\n"
            "script, target = sys.argv[1], sys.argv[2]\n"
            "sys.argv = [script, 'capacity', '--no-cpu', '--json', '--path', target]\n"
            "buf = io.StringIO()\n"
            "rc = 0\n"
            "try:\n"
            "    with contextlib.redirect_stdout(buf):\n"
            "        runpy.run_path(script, run_name='__main__')\n"
            "except SystemExit as exc:\n"
            "    rc = int(exc.code) if isinstance(exc.code, int) else 0\n"
            "heavy = ['disk_os.cli', 'disk_os.autopilot', 'disk_os.atlas', 'disk_os.core_reset', 'disk_os.tiering']\n"
            "loaded = [m for m in heavy if m in sys.modules]\n"
            "payload = json.loads(buf.getvalue())\n"
            "print(json.dumps({'rc': rc, 'loaded': loaded, 'schema': payload.get('schema'), 'decision': payload.get('data', {}).get('decision')}))\n"
        )
        p2 = subprocess.run(
            [sys.executable, "-c", probe_fast, bin_path, self.tmp],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(PKG_ROOT), "XDG_STATE_HOME": self.tmp},
            timeout=15.0,
            check=True,
        )
        info = json.loads(p2.stdout)
        self.assertIn(info["rc"], (0, 3))
        self.assertEqual(info["schema"], "siso-disk.cli.v1")
        self.assertIn(info["decision"], ("ready", "reduce", "defer", "unknown"))
        self.assertEqual(info["loaded"], [])

    def test_10_per_phase_autopilot_locks(self) -> None:
        lock_file = os.path.join(self.tmp, "phase.lock")

        # Dry-run (_phase_lock apply=False) must NOT hold an exclusive flock
        with autopilot._phase_lock(lock_file, apply=False):
            fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

        # Apply (_phase_lock apply=True) MUST hold exclusive flock and release on exit
        with autopilot._phase_lock(lock_file, apply=True):
            fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
        fd_after = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd_after, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd_after, fcntl.LOCK_UN)
        finally:
            os.close(fd_after)

        # run_autopilot(apply=True) uses multiple short per-phase run.lock acquisitions
        pol_path = os.path.join(self.tmp, "pol.json")
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump({"role": "linux-workstation"}, fh)
        pol = policy_mod.Policy.load(pol_path)
        state_db = os.path.join(self.tmp, "state.sqlite")
        store = LeaseStore(state_db)

        acquired: list[str] = []
        real_run_lock = autopilot.run_lock

        @contextlib.contextmanager
        def _recording_lock(path: str):
            acquired.append(os.path.basename(path))
            with real_run_lock(path):
                yield

        fake_health = mock.Mock(
            engine="btrfs",
            df_free_bytes=80 * 1024**3,
            df_total_bytes=200 * 1024**3,
            unallocated_bytes=80 * 1024**3,
            meta_phys_alloc_bytes=0,
            meta_slack_bytes=0,
            meta_pct_of_disk=0.0,
        )
        fake_engine = mock.Mock()
        fake_engine.fs_health.return_value = fake_health

        with mock.patch.object(autopilot, "run_lock", side_effect=_recording_lock):
            with mock.patch.object(autopilot, "detect_engine", return_value=fake_engine):
                with mock.patch.object(autopilot, "discover_worktrees", return_value=[]):
                    with mock.patch.object(autopilot, "reap_orphaned_headless_browsers", return_value={"detected_count": 0}):
                        autopilot.run_autopilot(
                            pol,
                            store,
                            apply=True,
                            file_issues=False,
                            runs_path=os.path.join(self.tmp, "runs.jsonl"),
                        )
        # Multiple short run.lock acquisitions confirm per-phase locking (not one monolithic lock)
        self.assertGreaterEqual(acquired.count("run.lock"), 4, acquired)

    def test_12_darwin_native_null_optional_mem_keys_never_trigger_ram_unknown(self) -> None:
        from disk_os import capacity, pressure

        raw_darwin = {
            "status": "ok",
            "mem_source": "vm_stat_free_inactive",
            "mem_total_bytes": 17179869184,
            "mem_avail_bytes": 6542774272,
            "host_mem_total_bytes": None,
            "host_mem_avail_bytes": None,
            "cgroup_limit_bytes": None,
            "cgroup_headroom_bytes": None,
            "swap_total_bytes": 6442450944,
            "swap_used_bytes": 5624823808,
            "swap_on_disk_bytes": 6442450944,
            "zram_orig_bytes": None,
            "zram_compr_bytes": None,
            "psi_mem_avg10": None,
            "psi_io_avg10": None,
            "memorystatus_level": 71,
            "pressure_level": 1,
            "probe_errors": {},
        }
        mem = pressure._memory_from_native(raw_darwin)
        self.assertIsNotNone(mem)
        assert mem is not None
        self.assertNotIn("host_mem_total_bytes", mem)
        self.assertNotIn("shared_mem_total_bytes", mem)
        job = capacity.Workload(jobs=1, disk_bytes=0, ram_bytes=0, floor_bytes=32 * 1024**3)
        res = capacity.decide(job, free=400 * 1024**3, mem=mem, claims=capacity.Claims())
        self.assertEqual(res["decision"], "ready", res)
        self.assertEqual(res["reasons"], [], res)
        self.assertIsInstance(res["ram_budget_bytes"], int)
        self.assertGreater(res["ram_budget_bytes"], 4 * 1024**3)

        # On macOS, verify both live native and Python probes yield a numeric ram_budget_bytes.
        if sys.platform == "darwin":
            mem_native = pressure.collect_memory()
            with mock.patch.dict(os.environ, {"SISO_DISK_NATIVE_DISABLE": "1"}):
                mem_py = pressure.collect_memory()
            res_n = capacity.decide(job, free=400 * 1024**3, mem=mem_native, claims=capacity.Claims())
            res_p = capacity.decide(job, free=400 * 1024**3, mem=mem_py, claims=capacity.Claims())
            self.assertIsInstance(res_n["ram_budget_bytes"], int, res_n)
            self.assertIsInstance(res_p["ram_budget_bytes"], int, res_p)
            self.assertNotIn("ram-unknown", res_n["reasons"])
            self.assertNotIn("ram-unknown", res_p["reasons"])


class TestV60MitOssHygiene(unittest.TestCase):
    def test_11_no_private_identifiers_in_v5_files(self) -> None:
        targets = [
            PKG_ROOT / "native" / "siso_disk_native.c",
            PKG_ROOT / "disk_os" / "native_fast.py",
            PKG_ROOT / "bin" / "siso-disk",
            PKG_ROOT / "tests" / "test_v60_native_c11_v5.py",
        ]
        # Disallow CGNAT mesh IPs, private mesh DNS domains, and real personal emails
        ts_ip_re = re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")
        ts_dom_re = re.compile(r"\." + r"ts\.net\b", re.IGNORECASE)
        email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net|invalid)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
        for path in targets:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(ts_ip_re.search(text), f"CGNAT IP leaked in {path}")
            self.assertIsNone(ts_dom_re.search(text), f"private mesh hostname leaked in {path}")
            self.assertIsNone(email_re.search(text), f"non-example email leaked in {path}")

        if _has_c_compiler():
            cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
            assert cc is not None
            with tempfile.TemporaryDirectory(prefix="diskos_v60_cc_") as td:
                out_bin = os.path.join(td, "strict_check")
                proc = subprocess.run(
                    [
                        cc,
                        "-std=c11",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-pthread",
                        "-o",
                        out_bin,
                        str(PKG_ROOT / "native" / "siso_disk_native.c"),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"strict C11 compile failed:\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
