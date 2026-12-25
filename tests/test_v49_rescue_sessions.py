"""INV-15: an old session with unsaved git work is packed, the pack restored once, and only then removed. Real files and git."""
from __future__ import annotations

import dataclasses
import glob
import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from disk_os import scratch
from disk_os.ephemeral import NOTES_DIRNAME, prune_ephemeral_sessions
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _git(cwd: str, *args: str) -> str:
    who = ["-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "gc.auto=0"]
    return subprocess.run(["git", *who, "-C", cwd, *args], check=True, capture_output=True, text=True).stdout.strip()


def _write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


class RescueSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.project = os.path.join(self.tmp, "seat", "tmp", "claude-1000", "-proj")
        self.remote = os.path.join(self.tmp, "remote.git")
        os.makedirs(self.project)
        os.makedirs(self.remote)
        _git(self.remote, "init", "-q", "--bare")
        root = os.path.join(self.tmp, "seat", "tmp", "claude-*", "*")
        self.policy = Policy(sacred_paths=(), ephemeral_roots=(root,), rescue_sessions=(root,), policy_source="test")
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        for name in ("discover_live_proc_paths", "discover_service_referenced_paths"):
            patcher = mock.patch(f"disk_os.ephemeral.{name}", return_value=set())
            patcher.start()
            self.addCleanup(patcher.stop)

    def _session(self, name: str, idle_h: float = 100.0) -> str:
        """A pushed commit with a large file, then a local commit, a changed file, a new file and a loose note."""
        sess = os.path.join(self.project, name)
        repo = os.path.join(sess, "scratchpad", "repo")
        os.makedirs(repo)
        _git(repo, "init", "-q")
        _write(os.path.join(repo, "big.bin"), os.urandom(300_000))
        _write(os.path.join(repo, "a.txt"), b"one\n")
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "pushed")
        _git(repo, "remote", "add", "origin", self.remote)
        _git(repo, "push", "-q", "origin", f"HEAD:refs/heads/{name}")
        _git(repo, "fetch", "-q", "origin")
        _write(os.path.join(repo, "b.txt"), b"two\n")
        _git(repo, "add", "b.txt")
        _git(repo, "commit", "-qm", "only here")
        _write(os.path.join(repo, "a.txt"), b"changed\n")
        _write(os.path.join(repo, "new.txt"), b"new\n")
        _write(os.path.join(sess, "scratchpad", "note.md"), b"note\n")
        self._age(sess, idle_h)
        return sess

    def _age(self, path: str, hours: float) -> None:
        ts = time.time() - hours * 3600.0
        for cur, dirs, files in os.walk(path, topdown=False):
            for n in files + dirs:
                os.utime(os.path.join(cur, n), (ts, ts), follow_symlinks=False)
        os.utime(path, (ts, ts))

    def _reap(self, policy: Policy | None = None, dry_run: bool = False) -> dict[str, str]:
        res = prune_ephemeral_sessions(policy or self.policy, self.store, min_idle_hours=12.0, dry_run=dry_run)
        return {os.path.basename(h["path"]): h["reason"] for h in res["held"]}

    def test_unsaved_work_is_packed_and_comes_back(self) -> None:
        sess = self._session("old")
        tip = _git(os.path.join(sess, "scratchpad", "repo"), "rev-parse", "HEAD")
        self.assertEqual(self._reap(), {})
        self.assertFalse(os.path.exists(sess))
        pack = os.path.join(self.project, NOTES_DIRNAME, "old.rescue")
        part = os.path.dirname(glob.glob(os.path.join(pack, "**", "repo.bundle"), recursive=True)[0])
        back = os.path.join(self.tmp, "back")
        _git(self.tmp, "clone", "-q", "--no-checkout", self.remote, back)
        _git(back, "fetch", "-q", os.path.join(part, "repo.bundle"), "HEAD")
        _git(back, "checkout", "-q", tip)
        _git(back, "apply", os.path.join(part, "worktree.diff"))
        subprocess.run(["tar", "-xzf", os.path.join(part, "untracked.tgz"), "-C", back], check=True)
        for name, text in (("a.txt", b"changed\n"), ("b.txt", b"two\n"), ("new.txt", b"new\n")):
            with open(os.path.join(back, name), "rb") as fh:
                self.assertEqual(fh.read(), text)
        self.assertTrue(os.path.exists(os.path.join(pack, "untracked.tgz")), "the loose note")

    def test_a_folder_the_policy_does_not_name_is_left(self) -> None:
        sess = self._session("old")
        held = self._reap(dataclasses.replace(self.policy, rescue_sessions=()))
        self.assertTrue(held["old"].startswith("dirty-tracked-changes"), held)
        self.assertTrue(os.path.isdir(sess))

    def test_under_three_idle_days_it_stays(self) -> None:
        sess = self._session("recent", idle_h=40.0)
        self.assertTrue(self._reap()["recent"].startswith("dirty-tracked-changes"))
        self.assertTrue(os.path.isdir(sess))

    def test_a_dry_run_writes_nothing(self) -> None:
        sess = self._session("old")
        self.assertEqual(self._reap(dry_run=True), {})
        self.assertTrue(os.path.isdir(sess))
        self.assertFalse(os.path.exists(os.path.join(self.project, NOTES_DIRNAME)))

    def test_a_pack_that_does_not_restore_keeps_the_session(self) -> None:
        sess = self._session("old")
        with mock.patch.object(scratch, "restore_drill", return_value={"ok": False, "reason": "broken"}):
            self.assertIn("drill-failed", self._reap()["old"])
        self.assertTrue(os.path.isdir(sess))
        self.assertEqual(os.listdir(os.path.join(self.project, NOTES_DIRNAME)), [])

    def test_a_secret_or_a_working_copy_elsewhere_keeps_it(self) -> None:
        secret, store = self._session("secret"), self._session("store")
        _write(os.path.join(secret, "scratchpad", ".env"), b"TOKEN=x\n")
        self._age(secret, 100.0)
        _git(os.path.join(store, "scratchpad", "repo"), "worktree", "add", "-q", "--detach", os.path.join(self.tmp, "copy"))
        self._age(store, 100.0)
        held = self._reap()
        self.assertTrue(held["secret"].startswith("sensitive-file"), held)
        self.assertIn("working-copies-elsewhere", held["store"])
        self.assertTrue(os.path.isdir(secret) and os.path.isdir(store))

    def _linked(self, name: str) -> tuple[str, str]:
        """A session that is a copy linked to a repo elsewhere, with a commit on its own branch, a change and a new file."""
        main = os.path.join(self.tmp, "main")
        if not os.path.isdir(main):
            os.makedirs(main)
            _git(main, "init", "-q")
            _write(os.path.join(main, "big.bin"), os.urandom(300_000))
            _write(os.path.join(main, "a.txt"), b"one\n")
            _git(main, "add", ".")
            _git(main, "commit", "-qm", "base")
        sess = os.path.join(self.project, name)
        copy = os.path.join(sess, "scratchpad", "base")
        os.makedirs(os.path.dirname(copy))
        _git(main, "worktree", "add", "-q", "-b", name, copy)
        _write(os.path.join(copy, "b.txt"), b"two\n")
        _git(copy, "add", "b.txt")
        _git(copy, "commit", "-qm", "on the branch")
        _write(os.path.join(copy, "a.txt"), b"changed\n")
        _write(os.path.join(copy, "new.txt"), b"new\n")
        self._age(sess, 100.0)
        return sess, main

    def test_a_linked_copy_leaves_its_commits_in_its_repo_and_its_files_in_the_pack(self) -> None:
        sess, main = self._linked("job")
        self.assertEqual(self._reap(), {})
        self.assertFalse(os.path.exists(sess))
        self.assertEqual(_git(main, "show", "job:b.txt"), "two")
        pack = os.path.join(self.project, NOTES_DIRNAME, "job.rescue")
        self.assertEqual(glob.glob(os.path.join(pack, "**", "repo.bundle"), recursive=True), [])
        diff = glob.glob(os.path.join(pack, "**", "worktree.diff"), recursive=True)[0]
        with open(diff, encoding="utf-8") as fh:
            self.assertIn("+changed", fh.read())
        self.assertTrue(os.path.exists(os.path.join(os.path.dirname(diff), "untracked.tgz")))

    def test_a_linked_copy_with_a_commit_on_no_branch_stays(self) -> None:
        sess, _main = self._linked("job")
        copy = os.path.join(sess, "scratchpad", "base")
        _git(copy, "checkout", "-q", "--detach")
        _git(copy, "commit", "-qam", "nobody else has this")
        _write(os.path.join(copy, "a.txt"), b"again\n")
        self._age(sess, 100.0)
        self.assertIn("commits-on-no-branch", self._reap()["job"])
        self.assertTrue(os.path.isdir(sess))


if __name__ == "__main__":
    unittest.main()
