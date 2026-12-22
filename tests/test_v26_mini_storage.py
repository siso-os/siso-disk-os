"""Real-FS regressions for the 11 Dec Mini storage audit (v2.6): clone-aware bytes, content-verified dedupe
(INV-16), git temp-pack garbage (INV-17), browser code-sign clones, truncated-size carry-forward, the macOS
self-match guard and the below-floor guard.

Clone and dedupe tests need a copy-on-write filesystem (APFS, Btrfs, XFS). tmpfs cannot clone, so the helper
looks for a CoW-capable temp dir ($SISO_DISK_TEST_DIR, ~/.cache, the system temp) and skips when none is found.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import platform
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from disk_os.autopilot import _cache_entry_is_safe, run_guard
from disk_os.clones import physical_key, unique_usage
from disk_os.dedupe import _comparable, dedupe_group
from disk_os.leases import LeaseStore
from disk_os.optimize_audit import _pack_stats, git_pack_churn_findings, recommended_gc_fix
from disk_os.policy import Policy
from disk_os.reapers import clone_belongs_to_live_browser, prune_git_garbage
from disk_os.scanner import _darwin_argv_paths, carry_forward_truncated, init_db

SYSTEM = platform.system()


def _write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _clone(src: str, dst: str) -> bool:
    if SYSTEM == "Darwin":
        lib = ctypes.CDLL(ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib", use_errno=True)
        return lib.clonefile(os.fsencode(src), os.fsencode(dst), 0) == 0
    r = subprocess.run(["cp", "--reflink=always", src, dst], capture_output=True)
    return r.returncode == 0


def _cow_tmpdir() -> str | None:
    for base in (os.environ.get("SISO_DISK_TEST_DIR"), os.path.expanduser("~/.cache"), tempfile.gettempdir()):
        if not base or not os.path.isdir(base):
            continue
        d = tempfile.mkdtemp(prefix="siso-disk-v26-", dir=base)
        a, b = os.path.join(d, "a"), os.path.join(d, "b")
        _write(a, os.urandom(65536))
        ok = _clone(a, b) and physical_key(a) is not None and physical_key(a) == physical_key(b)
        os.unlink(a)
        if os.path.exists(b):
            os.unlink(b)
        if ok:
            return d
        shutil.rmtree(d, ignore_errors=True)
    return None


class CowTestCase(unittest.TestCase):
    def setUp(self) -> None:
        d = _cow_tmpdir()
        if d is None:
            self.skipTest("no copy-on-write temp dir (set SISO_DISK_TEST_DIR to an APFS/Btrfs/XFS path)")
        self.tmp = os.path.realpath(d)
        self.addCleanup(shutil.rmtree, self.tmp, True)


class UniqueUsageTests(CowTestCase):
    def test_clones_count_once_and_copies_twice(self) -> None:
        _write(os.path.join(self.tmp, "a", "big"), os.urandom(300_000))
        os.makedirs(os.path.join(self.tmp, "b"))
        self.assertTrue(_clone(os.path.join(self.tmp, "a", "big"), os.path.join(self.tmp, "b", "big")))
        _write(os.path.join(self.tmp, "c", "own"), os.urandom(200_000))
        r = unique_usage([self.tmp], depth=1)
        by = {os.path.basename(x["path"]): x for x in r["regions"]}
        # The clone pair is one physical file shared across a and b, not two.
        self.assertEqual(by["a"]["physical_bytes"], 0)
        self.assertEqual(by["b"]["physical_bytes"], 0)
        self.assertGreaterEqual(by["a"]["cross_shared_bytes"], 300_000)
        self.assertGreaterEqual(by["c"]["physical_bytes"], 200_000)
        self.assertLess(r["total_physical_bytes"], r["total_logical_bytes"])


class DedupeTests(CowTestCase):
    def _lane(self, name: str, files: dict[str, bytes]) -> str:
        lane = os.path.join(self.tmp, "lanes", name)
        for rel, data in files.items():
            _write(os.path.join(lane, "node_modules", rel), data)
        old = time.time() - 7200
        for cur, dirs, fs in os.walk(lane):
            for n in dirs + fs:
                os.utime(os.path.join(cur, n), (old, old))
        os.utime(os.path.join(lane, "node_modules"), (old, old))
        return lane

    def test_identical_files_become_one_physical_copy_and_l0_is_untouched(self) -> None:
        same = os.urandom(120_000)
        main = self._lane("main", {"pkg/same.js": same})
        a = self._lane("a", {"pkg/same.js": same, "pkg/own.js": b"a" * 50_000})
        b = self._lane("b", {"pkg/same.js": same, "pkg/own.js": b"b" * 50_000})
        main_ino = os.lstat(os.path.join(main, "node_modules/pkg/same.js")).st_ino
        mtime_a = os.lstat(os.path.join(a, "node_modules/pkg/same.js")).st_mtime_ns
        policy = Policy(sacred_paths=(main,), policy_source="test")

        dry = dedupe_group([os.path.join(self.tmp, "lanes", "*")], policy, apply=False)
        self.assertEqual(dry["deduped"], 0)
        self.assertGreaterEqual(dry["candidate_bytes"], 2 * 120_000)

        res = dedupe_group([os.path.join(self.tmp, "lanes", "*")], policy, apply=True)
        self.assertEqual(res["deduped"], 2, res)
        self.assertEqual(res["races"], [])
        keys = {physical_key(os.path.join(x, "node_modules/pkg/same.js")) for x in (main, a, b)}
        self.assertEqual(len(keys), 1)
        # Content, mtime and the L0 source inode are unchanged; different content was never merged.
        for x in (main, a, b):
            with open(os.path.join(x, "node_modules/pkg/same.js"), "rb") as fh:
                self.assertEqual(fh.read(), same)
        self.assertEqual(os.lstat(os.path.join(main, "node_modules/pkg/same.js")).st_ino, main_ino)
        self.assertEqual(os.lstat(os.path.join(a, "node_modules/pkg/same.js")).st_mtime_ns, mtime_a)
        self.assertNotEqual(
            physical_key(os.path.join(a, "node_modules/pkg/own.js")),
            physical_key(os.path.join(b, "node_modules/pkg/own.js")),
        )
        # Re-running finds everything already shared and reads nothing.
        again = dedupe_group([os.path.join(self.tmp, "lanes", "*")], policy, apply=True)
        self.assertEqual(again["deduped"], 0)
        self.assertEqual(again["compared"], 1)  # only own.js a/b, which differ

    @unittest.skipUnless(SYSTEM == "Darwin", "APFS clones take the source's ACL")
    def test_target_with_acl_is_skipped(self) -> None:
        same = os.urandom(64_000)
        self._lane("a", {"p/x.js": same})
        b = self._lane("b", {"p/x.js": same})
        target = os.path.join(b, "node_modules/p/x.js")
        subprocess.run(["chmod", "+a", "everyone allow read", target], check=True)
        res = dedupe_group([os.path.join(self.tmp, "lanes", "*")], Policy(policy_source="test"), apply=True)
        self.assertEqual(res["deduped"], 0, res)
        self.assertIn("acl-present", res["skip_reasons"])
        self.assertIn("everyone", subprocess.run(["ls", "-le", target], capture_output=True, text=True).stdout)

    def test_provenance_tag_is_ignored_but_other_xattrs_still_gate(self) -> None:
        tagged = {b"com.apple.provenance": b"\x01\x02app-a", b"com.example.keep": b"v"}
        self.assertEqual(_comparable(tagged), {b"com.example.keep": b"v"})
        self.assertNotEqual(_comparable(tagged), _comparable({b"com.apple.provenance": b"\x01\x02app-a"}))
        if SYSTEM != "Darwin":
            return
        same = os.urandom(64_000)
        self._lane("a", {"p/x.js": same})
        b = self._lane("b", {"p/x.js": same})
        target = os.path.join(b, "node_modules/p/x.js")
        subprocess.run(["xattr", "-w", "com.example.keep", "v", target], check=True)
        res = dedupe_group([os.path.join(self.tmp, "lanes", "*")], Policy(policy_source="test"), apply=True)
        self.assertEqual(res["deduped"], 0, res)
        self.assertIn("xattrs-differ", res["skip_reasons"])

    def test_settling_lane_and_hardlinks_are_skipped(self) -> None:
        same = os.urandom(64_000)
        self._lane("a", {"p/x.js": same})
        b = self._lane("b", {"p/x.js": same})
        fresh = self._lane("c", {"p/x.js": same})
        linked = self._lane("d", {"p/x.js": same})
        os.link(os.path.join(linked, "node_modules", "p", "x.js"), os.path.join(linked, "node_modules", "p", "y.js"))
        os.utime(os.path.join(fresh, "node_modules"), None)  # just installed
        before_c = os.lstat(os.path.join(fresh, "node_modules/p/x.js")).st_ino
        before_d = os.lstat(os.path.join(linked, "node_modules/p/x.js")).st_ino
        res = dedupe_group([os.path.join(self.tmp, "lanes", "*")], Policy(policy_source="test"), apply=True)
        self.assertEqual(res["deduped"], 1, res)  # b only: c is settling, d is hardlinked
        self.assertEqual(os.lstat(os.path.join(fresh, "node_modules/p/x.js")).st_ino, before_c)
        self.assertEqual(os.lstat(os.path.join(linked, "node_modules/p/x.js")).st_ino, before_d)
        self.assertTrue(any(h["reason"] == "settling-recent-install" for h in res["held"]))
        self.assertIn("hardlink-or-flags", res["skip_reasons"])
        self.assertEqual(
            physical_key(os.path.join(b, "node_modules/p/x.js")),
            physical_key(os.path.join(self.tmp, "lanes", "a", "node_modules/p/x.js")),
        )


class GitGarbageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.repo = os.path.join(self.tmp, "repos", "r")
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        self.pack = os.path.join(self.repo, ".git", "objects", "pack")
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        self.policy = Policy(git_garbage_roots=(os.path.join(self.tmp, "repos"),), policy_source="test")

    def test_old_abandoned_tmp_pack_goes_fresh_and_open_ones_stay(self) -> None:
        old = os.path.join(self.pack, "tmp_pack_OLD")
        fresh = os.path.join(self.pack, "tmp_pack_NEW")
        held = os.path.join(self.pack, "tmp_idx_HELD")
        real = os.path.join(self.pack, "pack-abc.pack")
        for p in (old, fresh, held, real):
            _write(p, b"x" * 10_000)
        two_days = time.time() - 48 * 3600
        for p in (old, held, real):
            os.utime(p, (two_days, two_days))
        fd = os.open(held, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        if SYSTEM == "Linux":
            live = {os.path.realpath(held)}
        else:
            live = None
        with mock.patch("disk_os.reapers.discover_live_proc_paths", return_value=live or set()):
            dry = prune_git_garbage(self.policy, self.store, dry_run=True)
            self.assertEqual([os.path.basename(r["path"]) for r in dry["removed"]], ["tmp_pack_OLD"])
            self.assertTrue(os.path.exists(old))
            res = prune_git_garbage(self.policy, self.store, dry_run=False)
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(fresh))
        self.assertTrue(os.path.exists(held))
        self.assertTrue(os.path.exists(real))
        self.assertEqual(res["removed_count"], 1)
        self.assertTrue(any(h["reason"] == "open-by-process" for h in res["held"]))

    def test_killed_repack_tmp_pack_goes_only_when_its_pid_is_gone(self) -> None:
        # Regression (iss_0045): a killed `git repack` strands objects/pack/.tmp-<pid>-pack-<hash>.* that the
        # tmp_* prefixes never matched, so git-garbage reported 0 B while git count-objects showed 368.9 MiB garbage.
        dead = subprocess.Popen(["true"])
        dead.wait()
        h = "8818be374a2c567439548258da9a5ec93be5c2be"
        dead_pack = os.path.join(self.pack, f".tmp-{dead.pid}-pack-{h}.pack")
        dead_rev = os.path.join(self.pack, f".tmp-{dead.pid}-pack-{h}.rev")
        live_pack = os.path.join(self.pack, f".tmp-{os.getpid()}-pack-{h}.pack")   # repack still running
        fresh = os.path.join(self.pack, f".tmp-{dead.pid}-pack-{'0' * 40}.pack")    # inside the age gate
        decoy = os.path.join(self.pack, f".tmp-{dead.pid}-pack-notahash.pack")      # not git's name: never touched
        loose = os.path.join(self.repo, ".git", "objects", f".tmp-{dead.pid}-pack-{h}.pack")  # outside objects/pack
        real = os.path.join(self.pack, f"pack-{h}.pack")
        two_days = time.time() - 48 * 3600
        for p in (dead_pack, dead_rev, live_pack, fresh, decoy, loose, real):
            _write(p, b"x" * 10_000)
            if p != fresh:
                os.utime(p, (two_days, two_days))
        with mock.patch("disk_os.reapers.discover_live_proc_paths", return_value=set()):
            dry = prune_git_garbage(self.policy, self.store, dry_run=True)
            self.assertEqual(sorted(os.path.basename(r["path"]) for r in dry["removed"]),
                             sorted([os.path.basename(dead_pack), os.path.basename(dead_rev)]))
            self.assertTrue(os.path.exists(dead_pack))
            res = prune_git_garbage(self.policy, self.store, dry_run=False)
        self.assertEqual(res["removed_count"], 2)
        self.assertFalse(os.path.exists(dead_pack))
        self.assertFalse(os.path.exists(dead_rev))
        for kept in (live_pack, fresh, decoy, loose, real):
            self.assertTrue(os.path.exists(kept), kept)

    def test_l0_repo_is_skipped_unless_opted_in(self) -> None:
        garbage = os.path.join(self.pack, "tmp_pack_OLD")
        _write(garbage, b"x" * 10_000)
        two_days = time.time() - 48 * 3600
        os.utime(garbage, (two_days, two_days))
        sacred = Policy(git_garbage_roots=self.policy.git_garbage_roots, sacred_paths=(self.repo,), policy_source="t")
        with mock.patch("disk_os.reapers.discover_live_proc_paths", return_value=set()):
            res = prune_git_garbage(sacred, self.store, dry_run=False)
            self.assertTrue(os.path.exists(garbage))
            self.assertTrue(any(h["reason"].startswith("L0-repo") for h in res["held"]))
            opted = Policy(git_garbage_roots=self.policy.git_garbage_roots, sacred_paths=(self.repo,),
                           git_garbage_l0_ok=(self.repo,), policy_source="t")
            prune_git_garbage(opted, self.store, dry_run=False)
        self.assertFalse(os.path.exists(garbage))

    def test_bare_git_mirror_tmp_pack_discovered_and_l0_guarded(self) -> None:
        # Regression for bare CI git mirrors (e.g. ci-mirrors/repo.git) accumulating abandoned tmp_pack_* files
        # that were previously invisible to discover_git_dirs because they have no `.git` child directory.
        bare = os.path.join(self.tmp, "repos", "ci-mirrors", "sample.git")
        os.makedirs(os.path.dirname(bare), exist_ok=True)
        subprocess.run(["git", "init", "--bare", "-q", bare], check=True)
        pack = os.path.join(bare, "objects", "pack")
        os.makedirs(pack, exist_ok=True)
        old = os.path.join(pack, "tmp_pack_ABANDONED")
        fresh = os.path.join(pack, "tmp_pack_FRESH")
        held = os.path.join(pack, "tmp_idx_OPEN")
        real = os.path.join(pack, "pack-valid.pack")
        for p in (old, fresh, held, real):
            _write(p, b"z" * 10_000)
        two_days = time.time() - 48 * 3600
        for p in (old, held, real):
            os.utime(p, (two_days, two_days))

        # A decoy directory with a HEAD file but without bare = true must never be discovered.
        decoy = os.path.join(self.tmp, "repos", "ci-mirrors", "not-a-repo")
        os.makedirs(os.path.join(decoy, "objects", "pack"), exist_ok=True)
        os.makedirs(os.path.join(decoy, "refs"), exist_ok=True)
        _write(os.path.join(decoy, "HEAD"), b"ref: refs/heads/main\n")
        _write(os.path.join(decoy, "config"), b"[core]\n\tbare = false\n")
        decoy_tmp = os.path.join(decoy, "objects", "pack", "tmp_pack_DECOY")
        _write(decoy_tmp, b"d" * 10_000)
        os.utime(decoy_tmp, (two_days, two_days))

        fd = os.open(held, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        live = {os.path.realpath(held)} if SYSTEM == "Linux" else None

        # 1) When the bare mirror sits under an L0 sacred root, it is reported in held (visible!) and NOT deleted.
        sacred_parent = os.path.join(self.tmp, "repos", "ci-mirrors")
        sacred_policy = Policy(git_garbage_roots=(bare,), sacred_paths=(sacred_parent,), policy_source="t")
        with mock.patch("disk_os.reapers.discover_live_proc_paths", return_value=live or set()):
            res_l0 = prune_git_garbage(sacred_policy, self.store, dry_run=False)
        self.assertTrue(os.path.exists(old))
        self.assertTrue(any(h["path"] == bare and h["reason"].startswith("L0-repo") for h in res_l0["held"]))

        # 2) Under normal git_garbage_roots (or explicit git_garbage_l0_ok), only old unopen tmp_* in bare mirror is pruned.
        with mock.patch("disk_os.reapers.discover_live_proc_paths", return_value=live or set()):
            dry = prune_git_garbage(self.policy, self.store, dry_run=True)
            self.assertEqual([os.path.basename(r["path"]) for r in dry["removed"]], ["tmp_pack_ABANDONED"])
            self.assertTrue(os.path.exists(old))
            res = prune_git_garbage(self.policy, self.store, dry_run=False)
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(fresh))
        self.assertTrue(os.path.exists(held))
        self.assertTrue(os.path.exists(real))
        self.assertTrue(os.path.exists(decoy_tmp))
        self.assertEqual(res["removed_count"], 1)
        self.assertTrue(any(h["reason"] == "open-by-process" for h in res["held"]))

    def test_plan_marks_l0_sacred_and_excludes_from_reclaimable_total(self) -> None:
        # Regression: an agent misread `siso-disk plan` L0 bytes as reclaimable because L0 appeared unlabeled under
        # "DRY-RUN RECLAMATION PLAN". L0 MUST be labeled SACRED/never reclaimable and excluded from reclaimable_logical_bytes.
        import io
        from contextlib import redirect_stdout
        from disk_os.cli import _cmd_plan, _print_human
        from disk_os.scanner import init_db

        db = os.path.join(self.tmp, "plan.sqlite")
        conn = init_db(db)
        try:
            conn.execute(
                "INSERT INTO snapshots(ts, engine, device_bytes, allocated_bytes, unallocated_bytes, "
                "df_free_bytes, data_used_bytes, meta_phys_alloc_bytes, meta_phys_used_bytes, dynamic_reclaim) "
                "VALUES(1, 'apfs', 1000, 500, 500, 500, 500, 0, 0, 0)"
            )
            conn.execute(
                "INSERT INTO regions(snapshot_id, path, bytes, file_count, level, reason, truncated) "
                "VALUES(1, '/sacred', 16000000000, 10, 'L0', 'sacred', 0)"
            )
            conn.execute(
                "INSERT INTO regions(snapshot_id, path, bytes, file_count, level, reason, truncated) "
                "VALUES(1, '/cache', 2000000000, 10, 'L1', 'cache', 0)"
            )
            conn.execute(
                "INSERT INTO regions(snapshot_id, path, bytes, file_count, level, reason, truncated) "
                "VALUES(1, '/hold', 5000000000, 10, 'L4', 'hold', 0)"
            )
            conn.commit()
        finally:
            conn.close()

        data, _hints = _cmd_plan(db)
        self.assertFalse(data["tiers"]["L0"]["reclaimable"])
        self.assertFalse(data["tiers"]["L4"]["reclaimable"])
        self.assertTrue(data["tiers"]["L1"]["reclaimable"])
        self.assertEqual(data["reclaimable_logical_bytes"], 2_000_000_000)

        buf = io.StringIO()
        with redirect_stdout(buf):
            _print_human("plan", data, _hints, 1)
        out = buf.getvalue()
        self.assertIn("L0 SACRED, never reclaimable", out)
        self.assertIn("PROTECTED / NON-RECLAIMABLE TIERS", out)
        self.assertIn("L4 HOLD, never auto-reclaimed", out)
        self.assertIn("logical=1.86 GiB", out)


class BrowserCloneTests(unittest.TestCase):
    def test_clone_of_running_browser_is_kept(self) -> None:
        st = mock.Mock(st_birthtime=1_000_000.0, st_mtime=1_000_000.0)
        self.assertTrue(clone_belongs_to_live_browser(st, starts=[999_990.0]))
        self.assertTrue(clone_belongs_to_live_browser(st, starts=[998_500.0]))  # 25 min after start: still kept
        self.assertFalse(clone_belongs_to_live_browser(st, starts=[900_000.0]))
        self.assertFalse(clone_belongs_to_live_browser(st, starts=[]))
        self.assertTrue(clone_belongs_to_live_browser(st, starts=None))  # process list unreadable: keep all

    def test_clone_bundles_with_framework_symlinks_are_prunable(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(os.path.realpath(d), "com.google.Chrome.code_sign_clone")
            entry = os.path.join(root, "code_sign_clone.AbC123")
            _write(os.path.join(entry, "Google Chrome.app.bundle", "Contents", "Info.plist"), b"x")
            os.symlink("158.0", os.path.join(entry, "Google Chrome.app.bundle", "Contents", "Current"))
            policy = Policy(cache_paths=(root,), policy_source="test")
            dev = os.lstat(root).st_dev
            self.assertFalse(_cache_entry_is_safe(entry, dev, policy)[0])
            self.assertTrue(_cache_entry_is_safe(entry, dev, policy, allow_nested_symlinks=True)[0])


class SelfMatchTests(unittest.TestCase):
    def test_own_call_chain_argv_is_not_a_live_user(self) -> None:
        home = "/Users/me"
        ps = (
            "  100     1 /usr/bin/python3 /Users/me/.local/bin/siso-disk quarantine /Users/me/lanes/a\n"
            "   99    50 /bin/zsh -c siso-disk quarantine /Users/me/lanes/a\n"
            "  200     1 node /Users/me/lanes/b/server.js\n"
        )
        found = _darwin_argv_paths(ps, home, self_pids={100, 99})
        self.assertNotIn("/Users/me/lanes/a", found)
        self.assertIn("/Users/me/lanes/b/server.js", found)
        # Someone else naming the path still counts.
        found2 = _darwin_argv_paths(ps, home, self_pids={100})
        self.assertIn("/Users/me/lanes/a", found2)

    def test_only_siso_disk_ancestors_are_excluded(self) -> None:
        from disk_os.scanner import _self_chain_pids

        ppid = {100: 99, 99: 50, 50: 1}
        args = {100: "python3 siso-disk quarantine /x", 99: "sh -c siso-disk quarantine /x", 50: "make -C /Users/me/lane"}
        self.assertEqual(_self_chain_pids(ppid, args, start=100), {100, 99})


class TruncationCarryForwardTests(unittest.TestCase):
    def test_truncated_walk_reports_last_complete_size(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            conn = init_db(os.path.join(d, "index.sqlite"))
            now = int(time.time())
            for sid, ts in ((1, now - 20 * 86400), (2, now - 3600), (3, now - 60)):
                conn.execute("INSERT INTO snapshots VALUES (?, ?, 'apfs', 0, 0, 0, 0, 0, 0, 0, NULL)", (sid, ts))
            conn.execute("INSERT INTO regions VALUES (1, '/h/OLD', 50000, 10, 'L4', 'x', 0)")
            conn.execute("INSERT INTO regions VALUES (2, '/h/BIG', 97000, 10, 'L4', 'x', 0)")
            conn.execute("INSERT INTO regions VALUES (3, '/h/BIG', 8300, 3, 'L4', 'x', 1)")
            conn.commit()
            rows, carried = carry_forward_truncated(
                conn,
                [("/h/BIG", 8100, 2, "L4", "x", 1), ("/h/small", 5, 1, "L4", "x", 0), ("/h/OLD", 10, 1, "L4", "x", 1)],
            )
            self.assertEqual(carried, 1)
            self.assertEqual(rows[0][1], 97000)
            self.assertEqual(rows[0][5], 2)  # carried: blame keeps skipping it (INV-08), top prints ~
            self.assertEqual(rows[1][1], 5)
            self.assertEqual(rows[2][1:], (10, 1, "L4", "x", 1))  # 20-day-old size is too stale to carry
            conn.close()


class GuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        self.policy = Policy(policy_source=os.path.join(self.tmp, "policy.json"))
        self.issues = os.path.join(self.tmp, "issues.jsonl")
        self.runs = os.path.join(self.tmp, "runs.jsonl")

    def test_above_floor_does_nothing(self) -> None:
        r = run_guard(self.policy, self.store, floor_gib=10, apply=True, free_bytes=20 * 1024**3,
                      issues_path=self.issues, runs_path=self.runs)
        self.assertEqual(r["action"], "none")

    def test_below_floor_escalates_once_then_cools_down(self) -> None:
        fake = {"summary": {"df_free_after_bytes": 1, "total_reclaimed_bytes": 0}}
        with mock.patch("disk_os.autopilot.run_autopilot", return_value=fake) as ap:
            r = run_guard(self.policy, self.store, floor_gib=10, apply=True, free_bytes=1024**3,
                          issues_path=self.issues, runs_path=self.runs)
            self.assertEqual(r["action"], "escalated-autopilot")
            kwargs = ap.call_args.kwargs
            self.assertTrue(kwargs["escalated"])
            self.assertLessEqual(kwargs["cache_age_hours"], 6.0)
            self.assertIn("issue", r)  # still below the floor after the cycle
            r2 = run_guard(self.policy, self.store, floor_gib=10, apply=True, free_bytes=1024**3,
                           issues_path=self.issues, runs_path=self.runs)
            self.assertEqual(r2["action"], "cooldown")
            self.assertEqual(ap.call_count, 1)


class WorkspaceLayoutTests(unittest.TestCase):
    def test_lanes_get_lifecycle_main_stays_sacred_and_walls_hold(self) -> None:
        from disk_os.fleet import merge_policy, workspace_layout

        with tempfile.TemporaryDirectory() as d:
            home = os.path.realpath(d)
            for lane in ("main", "a", "b"):
                os.makedirs(os.path.join(home, "Demo_Workspace", "worktrees", "app1", lane, ".git"))
            os.makedirs(os.path.join(home, "Demo_Workspace", "_data", "scratch", "s1"))
            os.makedirs(os.path.join(home, "Client_Workspace", "worktrees", "app", "a", ".git"))
            os.makedirs(os.path.join(home, "New_Workspace", "worktrees", "x", "a", ".git"))
            os.makedirs(os.path.join(home, "Demo_Workspace", "worktrees", "solo", ".git"))
            os.makedirs(os.path.join(home, "Demo_Workspace", "worktrees", "app1", "master", ".git"))
            with mock.patch("disk_os.fleet.MANAGED_WORKSPACES", {"Demo_Workspace"}):
                lay = workspace_layout(home)
            self.assertIn(os.path.join(home, "New_Workspace"), lay["sacred_paths"])  # unknown: whole-L0
            self.assertIn(os.path.join(home, "Demo_Workspace", "worktrees", "solo"), lay["sacred_paths"])
            self.assertIn(os.path.join(home, "Demo_Workspace", "worktrees", "app1", "master"), lay["sacred_paths"])
            demo = os.path.join(home, "Demo_Workspace")
            self.assertIn(os.path.join(demo, "worktrees"), lay["worktree_roots"])
            self.assertIn(os.path.join(demo, "worktrees", "app1", "main"), lay["sacred_paths"])
            self.assertNotIn(demo, lay["sacred_paths"])
            self.assertIn(os.path.join(home, "Client_Workspace"), lay["sacred_paths"])
            self.assertNotIn(os.path.join(home, "Client_Workspace", "worktrees"), lay["worktree_roots"])
            self.assertEqual(lay["ephemeral_roots"], [os.path.join(demo, "_data", "scratch")])
            self.assertEqual([g["name"] for g in lay["dedupe_groups"]], ["demo-app1"])
            policy = Policy(sacred_paths=tuple(lay["sacred_paths"]), worktree_roots=tuple(lay["worktree_roots"]),
                            policy_source="test")
            self.assertEqual(policy.classify(os.path.join(demo, "worktrees", "app1", "main"))[0], "L0")
            self.assertEqual(policy.classify(os.path.join(demo, "worktrees", "app1", "a"))[0], "L2")

            # Merging never removes a person's sacred path, only adds what is missing.
            existing = {"sacred_paths": [demo], "worktree_roots": []}
            merged, added = merge_policy(existing, {**lay})
            self.assertIn(demo, merged["sacred_paths"])
            self.assertTrue(any(a.startswith("worktree_roots+=") for a in added))


class PackChurnAuditTests(unittest.TestCase):
    """Mini leaked ~5 GB/hr: bare CI mirrors / many-pack repos without gc.auto=0 + maintenance.auto=false let
    background `git gc --auto` -> `git repack` run, get killed, and strand tmp_pack_* + duplicate packs."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="siso-disk-packchurn-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        # Isolate from the developer's/CI host's own git config so the verdict depends only on the repo config.
        env = mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull})
        env.start()
        self.addCleanup(env.stop)
        self.root = os.path.join(self.tmp, "repos")
        self.bare = os.path.join(self.root, "ci-mirrors", "sample.git")
        self.normal = os.path.join(self.root, "partial-clone")
        os.makedirs(os.path.dirname(self.bare))
        subprocess.run(["git", "init", "--bare", "-q", self.bare], check=True)
        subprocess.run(["git", "init", "-q", self.normal], check=True)
        self.normal_git = os.path.join(self.normal, ".git")
        self.policy = Policy(git_garbage_roots=(self.root,), policy_source="t")

    def _packs(self, git_dir: str, n: int) -> None:
        for i in range(n):
            _write(os.path.join(git_dir, "objects", "pack", f"pack-{i:040x}.pack"), b"p")

    def _protect(self, git_dir: str) -> None:
        subprocess.run(["git", f"--git-dir={git_dir}", "config", "gc.auto", "0"], check=True)
        subprocess.run(["git", f"--git-dir={git_dir}", "config", "maintenance.auto", "false"], check=True)

    def _by_dir(self) -> dict[str, dict]:
        return {f["fingerprint"].split(":", 2)[2]: f for f in git_pack_churn_findings(self.policy)}

    def test_many_packs_without_gc_off_flagged_on_bare_and_non_bare(self) -> None:
        self._packs(self.bare, 51)
        self._packs(self.normal_git, 51)
        found = self._by_dir()
        self.assertEqual(set(found), {os.path.realpath(self.bare), os.path.realpath(self.normal_git)})
        for git_dir, f in found.items():
            self.assertEqual(f["category"], "git-pack-churn")
            self.assertEqual(f["recommended_fix"], recommended_gc_fix(git_dir))
            self.assertIn(f"--git-dir={git_dir} config gc.auto 0 && ", f["recommended_fix"])
            self.assertIn(f"--git-dir={git_dir} config maintenance.auto false", f["recommended_fix"])
            self.assertIn("gc.auto=0", f["title"])

    def test_tmp_pack_alone_flags_and_counts_reclaim_bytes(self) -> None:
        _write(os.path.join(self.bare, "objects", "pack", "tmp_pack_LEAK"), b"x" * 4096)
        _write(os.path.join(self.normal_git, "objects", "pack", "tmp_pack_LEAK"), b"x" * 2048)
        found = self._by_dir()
        self.assertEqual(found[os.path.realpath(self.bare)]["estimated_reclaim_bytes"], 4096)
        self.assertEqual(found[os.path.realpath(self.normal_git)]["estimated_reclaim_bytes"], 2048)

    def test_repack_tmp_pack_counts_as_garbage_not_as_a_pack(self) -> None:
        name = ".tmp-12062-pack-8818be374a2c567439548258da9a5ec93be5c2be.pack"
        _write(os.path.join(self.bare, "objects", "pack", name), b"x" * 4096)
        _write(os.path.join(self.bare, "objects", "pack", "pack-" + "a" * 40 + ".pack"), b"p")
        self.assertEqual(_pack_stats(self.bare), (1, 1, 4096))

    def test_small_clean_repos_not_flagged(self) -> None:
        self._packs(self.bare, 50)  # threshold is strictly greater than 50
        self._packs(self.normal_git, 3)
        self.assertEqual(git_pack_churn_findings(self.policy), [])

    def test_clean_pass_when_gc_auto_zero_and_maintenance_off(self) -> None:
        for g in (self.bare, self.normal_git):
            self._packs(g, 60)
            _write(os.path.join(g, "objects", "pack", "tmp_pack_LEAK"), b"x")
            self._protect(g)
        self.assertEqual(git_pack_churn_findings(self.policy), [])

    def test_half_configured_is_still_flagged_and_audit_is_read_only(self) -> None:
        self._packs(self.bare, 60)
        subprocess.run(["git", f"--git-dir={self.bare}", "config", "gc.auto", "0"], check=True)
        cfg = os.path.join(self.bare, "config")
        with open(cfg, "rb") as fh:
            before = fh.read()
        found = self._by_dir()
        f = found[os.path.realpath(self.bare)]
        self.assertIn("maintenance.auto=false", f["title"])
        self.assertNotIn("missing gc.auto=0", f["title"])
        with open(cfg, "rb") as fh:
            self.assertEqual(fh.read(), before)

    def test_surfaces_in_optimize_audit(self) -> None:
        from disk_os.autopilot import optimize_audit

        self._packs(self.bare, 51)
        res = optimize_audit(self.policy)
        self.assertTrue(any(f["category"] == "git-pack-churn" for f in res["findings"]))


if __name__ == "__main__":
    unittest.main()
