"""INV-36 and INV-37: programs lie compressed, and a partial clone lets go only of files its remote is proven to hold."""
from __future__ import annotations

import glob
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from disk_os import autopilot, compress, thin
from disk_os.autopilot import run_guard
from disk_os.leases import LeaseStore
from disk_os.policy import Policy

GIB = 1024**3
OLD = "2020-01-01T00:00:00Z"
WHO = {f"GIT_{who}_{what}": "t@t.invalid" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}


class Room(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.store = LeaseStore(os.path.join(self.tmp, "state", "state.sqlite"), os.path.join(self.tmp, "ledgers"))

    def patch(self, *args, **kw) -> mock.Mock:
        patcher = mock.patch.object(*args, **kw)
        self.addCleanup(patcher.stop)
        return patcher.start()


class Settings(Room):
    def test_read_from_the_policy_and_off_without_it(self) -> None:
        path = os.path.join(self.tmp, "policy.json")
        for told, want in (({}, (0.0, (), ())), ({"aim_gib": 50, "compress_folders": ["~/x"], "thin_clones": ["/y"]},
                                                 (50.0, (os.path.realpath(os.path.expanduser("~/x")),), (os.path.realpath("/y"),)))):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(told, fh)
            policy = Policy.load(path)
            self.assertEqual((policy.aim_gib, policy.compress_folders, policy.thin_clones), want)
        self.assertEqual(compress.compress_folders(Policy(), self.store, dry_run=False)["folders"], [])
        self.assertEqual(thin.thin_clones(Policy(), self.store, dry_run=False)["repos"], [])

    def test_below_the_aim_finished_copies_wait_a_third_as_long(self) -> None:
        for free, aim, want in ((40, 50, 2), (60, 50, 6), (40, 0, 6), (20, 0, 2)):
            with self.subTest(free=free, aim=aim), \
                    mock.patch("disk_os.autopilot.reap_orphaned_headless_browsers", return_value={"detected_count": 0}), \
                    mock.patch("disk_os.autopilot.run_autopilot", return_value={"summary": {"df_free_after_bytes": 1 << 40}}), \
                    mock.patch("disk_os.autopilot.sweep_finished", return_value={}) as sweep:
                policy = Policy(policy_source="test", aim_gib=aim, finished_copies={"landed_hours": 6})
                run_guard(policy, self.store, floor_gib=30, free_bytes=free * GIB)
                self.assertEqual(sweep.call_args[0][0].finished_copies["landed_hours"], want)


@unittest.skipUnless(sys.platform == "darwin", "macOS stores files compressed")
class Compress(Room):
    def setUp(self) -> None:
        super().setUp()
        self.patch(compress, "WAIT", -60.0)  # a file made just now is old enough
        self.folder = os.path.join(self.tmp, "programs")
        self.policy = Policy(policy_source="test", compress_folders=(self.folder,))

    def file(self, name: str, data: bytes = b"the same words again\n" * 9000, mode: int = 0o644) -> str:
        path = os.path.join(self.folder, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, mode)
        os.utime(path, (1_600_000_000, 1_600_000_000))
        return path

    def run_it(self, **kw) -> dict:
        return compress.compress_folders(self.policy, self.store, dry_run=False, **kw)["folders"][0]

    @staticmethod
    def look(path: str) -> tuple:
        s = os.lstat(path)
        with open(path, "rb") as fh:
            return s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime, fh.read()

    @staticmethod
    def small(path: str) -> bool:
        return bool(os.lstat(path).st_flags & compress.COMPRESSED)

    def test_same_file_on_less_disk_and_each_file_once(self) -> None:
        tool = self.file("bin/tool", b"#!/bin/sh\necho works\n" + b"# words\n" * 20000, 0o755)
        os.utime(os.path.dirname(tool), (1_500_000_000, 1_500_000_000))
        before, blocks = self.look(tool), os.lstat(tool).st_blocks
        self.assertEqual(compress.compress_folders(self.policy, self.store)["folders"][0]["files"], 1)
        self.assertFalse(self.small(tool))
        done = self.run_it()
        self.assertEqual(done["files"], 1)
        self.assertEqual(done["freed_bytes"], (blocks - os.lstat(tool).st_blocks) * 512)
        self.assertLess(os.lstat(tool).st_blocks, blocks / 2)
        self.assertTrue(self.small(tool))
        self.assertEqual(self.look(tool), before)
        self.assertEqual(os.lstat(os.path.dirname(tool)).st_mtime, 1_500_000_000)
        self.assertEqual(subprocess.run([tool], capture_output=True, text=True, check=True).stdout, "works\n")
        self.file("noise", os.urandom(100_000))
        self.run_it()
        with mock.patch.object(compress, "_store") as again, mock.patch.object(compress, "WAIT", 0.0):
            self.run_it()
        again.assert_not_called()

    def test_what_it_leaves_alone(self) -> None:
        plain = self.file("plain")
        alone = [self.file("tiny", b"x" * 9000), self.file("noise", os.urandom(100_000)), self.file("My.app/Contents/x"),
                 self.file("repo/.git/x"), self.file("linked"), self.file("copied"), self.file("busy")]
        os.link(alone[4], alone[4] + "-too")
        subprocess.run(["cp", "-c", alone[5], alone[5] + "-too"], check=True)
        outside = os.path.join(self.tmp, "outside")
        os.rename(self.file("moved"), outside)
        os.symlink(outside, os.path.join(self.folder, "a-link"))
        with open(alone[6], "rb"):
            self.assertEqual(self.run_it()["files"], 1)
        self.assertTrue(self.small(plain))
        self.assertEqual([p for p in [*alone, outside] if self.small(p)], [])
        self.assertEqual(glob.glob(os.path.join(self.tmp, "state", "compress-*")), [])

    def test_a_file_that_changes_meanwhile_keeps_its_new_words(self) -> None:
        path, real = self.file("f"), compress.filecmp.cmp
        with mock.patch.object(compress.filecmp, "cmp", return_value=False):
            self.assertEqual(self.run_it()["files"], 0)
        self.assertFalse(self.small(path))
        os.unlink(os.path.join(self.tmp, "state", compress.BOOK))  # look at the same file again

        def slow(a: str, b: str, shallow: bool) -> bool:
            same = real(a, b, shallow=shallow)
            with open(path, "ab") as fh:
                fh.write(b"new")
            return same
        with mock.patch.object(compress.filecmp, "cmp", side_effect=slow):
            self.assertEqual(self.run_it()["files"], 0)
        self.assertTrue(self.look(path)[-1].endswith(b"new"))

    def test_out_of_time_goes_on_and_protected_or_linked_folders_stay(self) -> None:
        files = [self.file("a"), self.file("b")]
        self.assertIn("stopped", self.run_it(budget_s=-1))
        self.assertEqual(sum(map(self.small, files)), 1)
        self.assertNotIn("stopped", self.run_it())
        self.assertEqual(sum(map(self.small, files)), 2)
        safe, link = os.path.join(self.tmp, "safe"), os.path.join(self.tmp, "link")
        os.mkdir(safe)
        os.symlink(self.folder, link)
        policy = Policy(policy_source="test", sacred_paths=(safe,), compress_folders=(safe, link, "/nowhere"))
        rows = compress.compress_folders(policy, self.store, dry_run=False)["folders"]
        self.assertEqual([bool(r.get("skipped")) for r in rows], [True] * 3)

    def test_a_nearly_full_disk_takes_fresh_files_largest_first(self) -> None:
        self.patch(compress, "WAIT", 24 * 3600.0)
        temporary = os.path.join(self.tmp, "temporary")
        os.makedirs(temporary)
        self.patch(compress, "TEMPORARY", temporary)
        little, big = self.file("little"), self.file("big", b"many of the same words\n" * 90000)
        passing = self.file("../temporary/passing", b"a result\n" * 30000)
        self.assertEqual(self.run_it()["files"], 0)  # a normal round waits a day
        self.assertEqual(self.run_it(low=True)["files"], 0)  # written this minute
        self.patch(compress, "LOW_WAIT", -60.0)
        self.patch(compress, "LARGEST", os.path.getsize(big) - 1)
        before, order, real = [self.look(p) for p in (little, big, passing)], [], compress._store
        with mock.patch.object(compress, "in_use", return_value={little}):
            self.run_it(low=True)
        self.assertEqual([self.small(p) for p in (little, big, passing)], [False, False, True])  # open; too large; done
        self.patch(compress, "LARGEST", 1 << 40)
        with mock.patch.object(compress, "_store", side_effect=lambda p, *a: order.append(p) or real(p, *a)):
            rows = compress.compress_folders(self.policy, self.store, dry_run=False, low=True)
        self.assertEqual(order, [big, little])
        self.assertGreater(rows["freed_bytes"], 0)
        self.assertTrue(self.small(little) and self.small(big))
        self.assertEqual([self.look(p) for p in (little, big, passing)], before)


class FirstAid(Room):
    def test_the_guard_packs_before_all_else_only_when_space_is_critical(self) -> None:
        gib, order = 1024**3, []
        policy = Policy(policy_source="test", compress_folders=("/nowhere",), finished_copies={"landed_hours": 6},
                        alarm={"below_gib": 25, "command": ["true"]})
        packed = mock.patch.object(autopilot, "compress_folders", side_effect=lambda *a, **kw: order.append(kw) or {"freed_bytes": 7})
        swept = mock.patch.object(autopilot, "sweep_finished", side_effect=lambda *a: order.append("finished") or {})
        with packed, swept, mock.patch.object(autopilot, "run_autopilot", return_value={"summary": {"df_free_after_bytes": 0}}), \
                mock.patch.object(autopilot, "reap_orphaned_headless_browsers", return_value={"detected_count": 0}):
            for free in (26, 24, 24):
                if free == 24 and len(order) == 1:  # finished copies are due again
                    os.unlink(os.path.join(os.path.dirname(self.store.db_path), autopilot.FINISHED_STAMP))
                run_guard(policy, self.store, floor_gib=30, apply=True, free_bytes=free * gib, issues_path=os.path.join(self.tmp, "i.jsonl"),
                          runs_path=os.path.join(self.tmp, "r.jsonl"))
        self.assertEqual(order, ["finished", {"dry_run": False, "budget_s": 300.0, "low": True}, "finished"])  # then a pause


class Thin(Room):
    """The remote: `big` changes once on main, long ago; `side` holds a file of its own; `gone` is deleted there later."""

    def git(self, repo: str, *args: str, when: str = OLD, lazy: bool = False) -> str:
        env = {**os.environ, **WHO, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when, "GIT_NO_LAZY_FETCH": "0" if lazy else "1"}
        return subprocess.run(["git", "-C", repo, *args], env=env, text=True, check=True, capture_output=True).stdout.strip()

    def commit(self, repo: str, name: str, when: str = OLD) -> str:
        with open(os.path.join(repo, name), "wb") as fh:
            fh.write(os.urandom(150_000))
        self.git(repo, "add", name)
        self.git(repo, "commit", "-q", "-m", name, when=when)
        return self.git(repo, "rev-parse", f"HEAD:{name}")

    def setUp(self) -> None:
        super().setUp()
        self.patch(thin, "WORTH", 1)
        self.remote, self.repo = os.path.join(self.tmp, "remote"), os.path.join(self.tmp, "repos", "r")
        subprocess.run(["git", "init", "-q", "-b", "main", self.remote], check=True)
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            self.git(self.remote, "config", key, "true")
        self.old, self.new = self.commit(self.remote, "big"), self.commit(self.remote, "big")
        self.blobs = {}
        for branch in ("side", "gone"):
            self.git(self.remote, "checkout", "-q", "-b", branch, "main")
            self.blobs[branch] = self.commit(self.remote, branch)
        self.git(self.remote, "checkout", "-q", "main")
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", f"file://{self.remote}", self.repo], check=True)
        for blob in (self.old, *self.blobs.values()):
            self.git(self.repo, "cat-file", "-e", blob, lazy=True)
        self.policy = Policy(policy_source="test", git_garbage_roots=(os.path.join(self.tmp, "repos"),), thin_clones=(self.repo,))

    def here(self, repo: str | None = None) -> set[str]:
        return set(self.git(repo or self.repo, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").split())

    def thin(self, dry_run: bool = False) -> dict:
        return thin.thin_clones(self.policy, self.store, dry_run)["repos"][0]

    def test_an_old_file_goes_and_comes_back_when_asked(self) -> None:
        mine = self.commit(self.repo, "mine")
        self.git(self.repo, "multi-pack-index", "write")
        before = self.here()
        self.assertEqual(self.thin(dry_run=True)["files"], 3)
        self.assertEqual(self.here(), before)
        row = self.thin()
        self.assertNotIn("error", row)
        self.assertGreater(row["freed_bytes"], 3 * 150_000)
        self.assertEqual(before - self.here(), {self.old, *self.blobs.values()})
        self.assertLessEqual({self.new, mine}, self.here())
        self.git(self.repo, "fsck", "--connectivity-only")
        self.assertEqual(self.git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(len(glob.glob(self.repo + "/.git/objects/pack/*.promisor")), 1)
        self.assertEqual(self.git(self.repo, "cat-file", "-s", self.old, lazy=True), "150000")
        self.assertEqual(self.thin()["files"], 1)

    def test_what_is_used_here_or_not_proven_there_stays(self) -> None:
        self.git(self.repo, "branch", "keep", "origin/side")
        self.git(self.remote, "branch", "-q", "-D", "gone")
        self.assertEqual(self.thin()["files"], 1)
        self.assertLessEqual(set(self.blobs.values()), self.here())
        self.assertNotIn(self.old, self.here())

    def test_an_index_and_a_commit_of_this_week_count_as_use(self) -> None:
        other = os.path.join(self.tmp, "other")
        self.git(self.repo, "worktree", "add", "-q", "--detach", other)
        self.git(other, "read-tree", "origin/side")
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.git(self.repo, "checkout", "-q", "-b", "week", "origin/gone")
        self.git(self.repo, "commit", "-q", "--allow-empty", "-m", "now", when=now)
        self.git(self.repo, "rm", "-q", "gone")
        self.git(self.repo, "commit", "-q", "-m", "without", when=now)
        self.assertEqual(self.thin()["files"], 1)
        self.assertLessEqual(set(self.blobs.values()), self.here())

    def test_held_when_borrowed_silent_or_another_kind(self) -> None:
        before = self.here()
        borrower = os.path.join(self.tmp, "repos", "b")
        subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", self.repo, borrower], check=True, capture_output=True)
        self.assertIn("borrows", self.thin()["held"])
        self.policy = Policy(policy_source="test", thin_clones=(self.repo,))
        with mock.patch.object(thin, "SPARE", 1 << 60):
            self.assertIn("free space", self.thin()["held"])
        with mock.patch.object(thin, "WORTH", 1 << 60):
            self.assertIn("too little", self.thin()["held"])
        os.rename(self.remote, self.remote + "-away")
        self.assertIn("ls-remote", self.thin()["error"])
        self.git(self.repo, "config", "remote.origin.partialclonefilter", "tree:0")
        self.assertIn("blob:none", self.thin()["held"])
        self.assertEqual(self.here(), before)

    def test_a_wrong_or_cut_off_pack_changes_nothing(self) -> None:
        before, real = self.here(), thin._lines

        def broken(repo: str, *args: str, feed=()):
            return real(repo, *args, feed=list(feed)[1:] if "pack-objects" in args else feed)
        with mock.patch.object(thin, "_lines", side_effect=broken):
            self.assertIn("exactly what stays", self.thin()["error"])
        with mock.patch.object(thin.os, "rename", side_effect=OSError("cut off")):
            self.assertEqual(self.thin()["error"], "cut off")
        self.assertEqual(self.here(), before)
        self.assertEqual(glob.glob(self.repo + "/.git/objects/pack/tmp_*"), [])


if __name__ == "__main__":
    unittest.main()
