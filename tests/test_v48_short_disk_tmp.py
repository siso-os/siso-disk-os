"""INV-25 below the floor: a large folder with a chosen name leaves the system's temp root after 6 idle hours, and
nothing else about what is kept changes."""
from __future__ import annotations

import os
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock

from disk_os import tmpwatch
from disk_os.policy import Policy
from disk_os.scratch import is_regenerable_rel


class ShortDisk(unittest.TestCase):
    def setUp(self) -> None:
        top = tempfile.TemporaryDirectory()
        self.addCleanup(top.cleanup)
        self.root, self.house = (os.path.join(os.path.realpath(top.name), name) for name in ("tmp", "house"))
        os.makedirs(self.root)
        os.makedirs(self.house)
        self.services: set[str] = set()
        for name, value in (("NAMED_FROM", 1000), ("discover_service_referenced_paths", lambda: self.services),
                            ("root_kind", lambda root: self.kind), ("discover_live_proc_paths", lambda: self.live)):
            patch = mock.patch.object(tmpwatch, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.kind, self.live = "os_tmp", set()
        home = mock.patch.dict(os.environ, {"HOME": self.house})  # A test's own temp root may be under the real ~/.cache.
        home.start()
        self.addCleanup(home.stop)

    def folder(self, name: str, hours: float = 7, size: int = 2000, file: str = "node_modules/a.js") -> str:
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(os.path.join(path, file)))
        with open(os.path.join(path, file), "wb") as fh:
            fh.write(os.urandom(size))
        self.age(path, hours)
        return path

    def age(self, path: str, hours: float) -> None:
        when = time.time() - hours * 3600
        for cur, dirs, files in os.walk(path):
            for name in dirs + files:
                os.utime(os.path.join(cur, name), (when, when), follow_symlinks=False)
        os.utime(path, (when, when))

    def sweep(self, short: bool = True, **more: int) -> dict:
        policy = Policy(tmp_roots=(self.root,), tmp_rescue_house=self.house)
        return tmpwatch.sweep_tmp(policy, None, apply=True, short=short, **more)

    def why(self, res: dict, path: str) -> str:
        return next((row["reason"] for row in res["held"] if row["path"] == path), "")

    def test_a_large_idle_folder_goes_only_from_a_short_disk(self) -> None:
        path = self.folder("review")
        self.assertEqual(self.why(self.sweep(short=False), path), "unknown-class")
        self.assertEqual(self.sweep()["reaped_count"], 1)
        self.assertFalse(os.path.exists(path))

    def test_small_recent_used_and_session_folders_stay(self) -> None:
        small, recent, busy = self.folder("small", size=10), self.folder("recent", hours=5), self.folder("busy")
        named, session = self.folder("served"), self.folder("claude-501")
        self.live, self.services = {busy + "/node_modules/a.js"}, {named + "/run.sh"}
        res = self.sweep()
        self.assertEqual(res["reaped_count"], 0)
        self.assertEqual([self.why(res, path).split(":")[0] for path in (small, recent, busy, named, session)],
                         ["unknown-class", "age-gate", "live-process", "a-service-names-it", "unknown-class"])

    def test_one_new_file_deep_inside_keeps_the_folder(self) -> None:
        path = self.folder("review", file="a/b/c.txt")
        os.utime(os.path.join(path, "a/b/c.txt"))
        self.assertTrue(self.why(self.sweep(), path).startswith("age-gate:named"))

    def test_files_nobody_else_has_are_kept_aside_or_hold_the_folder(self) -> None:
        path = self.folder("notes", file="notes.txt")
        self.assertTrue(self.why(self.sweep(entry_cap=100), path))
        self.assertTrue(os.path.exists(path))
        res = self.sweep()
        self.assertEqual((res["reaped_count"], res["rescued_count"]), (1, 1))
        with tarfile.open(res["rescued"][0]["tar"]) as kept:
            self.assertTrue(any(name.endswith("notes.txt") for name in kept.getnames()))

    def test_a_secret_and_unpushed_work_are_never_lost(self) -> None:
        secret, repo = self.folder("secret", file=".env"), self.folder("repo", file="work.txt")
        for args in (["init", "-q"], ["add", "."], ["-c", "user.name=a", "-c", "user.email=a@b", "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True)
        self.age(repo, 7)
        res = self.sweep()
        self.assertTrue(self.why(res, secret).startswith("sensitive-file"))
        self.assertTrue(os.path.exists(repo) or res["rescued_count"] == 1)

    def test_a_folder_of_our_own_keeps_its_unknown_names(self) -> None:
        self.kind = "persistent"
        named, temp, fresh = self.folder("review", 200), self.folder("t-Ab3dE9", 25), self.folder("t-Zb3dE9", 23)
        self.assertEqual(self.sweep(short=False)["reaped_count"], 0)
        self.sweep()
        self.assertEqual([os.path.exists(path) for path in (named, temp, fresh)], [True, False, True])


class TestCaches(unittest.TestCase):
    def test_a_test_cache_is_made_again_wherever_it_lies(self) -> None:
        for rel in (".pytest_cache/.gitignore", "ops/core/.pytest_cache/.gitignore", "a/.ruff_cache/"):
            self.assertTrue(is_regenerable_rel(rel, set()), rel)
        for rel in (".claude/settings.local.json", "notes/pytest_cache.txt", ".env"):
            self.assertFalse(is_regenerable_rel(rel, set()), rel)


if __name__ == "__main__":
    unittest.main()
