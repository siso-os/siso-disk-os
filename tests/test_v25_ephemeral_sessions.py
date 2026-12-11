"""Real-FS tests for L1 ephemeral agent-session scratch reaping (ISS: 72 GB of idle Claude session scratch)."""
from __future__ import annotations

import os
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock

from disk_os.ephemeral import NOTES_DIRNAME, prune_ephemeral_sessions
from disk_os.leases import LeaseStore
from disk_os.policy import Policy


def _git(cwd: str, *args: str) -> None:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="T",
        GIT_AUTHOR_EMAIL="t@example.com",
        GIT_COMMITTER_NAME="T",
        GIT_COMMITTER_EMAIL="t@example.com",
    )
    cmd = ["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-C", cwd, *args]
    subprocess.run(cmd, check=True, capture_output=True, env=env)


def _write(path: str, data: str = "x") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)


def _backdate(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    for cur, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts))


def _policy(root_glob: str, sacred: tuple[str, ...] = ()) -> Policy:
    return Policy(sacred_paths=sacred, ephemeral_roots=(root_glob,), policy_source="test-policy")


class EphemeralSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.project = os.path.join(self.tmp, "seat", "tmp", "claude-1000", "-proj")
        os.makedirs(self.project)
        self.glob = os.path.join(self.tmp, "seat", "tmp", "claude-*", "*")
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        patcher = mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value=set())
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def _session(self, name: str, idle_hours: float = 72.0) -> str:
        sess = os.path.join(self.project, name)
        _write(os.path.join(sess, "scratchpad", "notes.md"), "keep me")
        _write(os.path.join(sess, "scratchpad", "clone", "node_modules", "pkg", "index.js"), "y" * 4096)
        _backdate(sess, idle_hours)
        return sess

    def test_idle_session_is_reaped_and_notes_kept(self) -> None:
        sess = self._session("old")
        res = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        self.assertEqual(res["pruned_count"], 1)
        self.assertFalse(os.path.exists(sess))
        kept = os.path.join(self.project, NOTES_DIRNAME, "old.tar.gz")
        with tarfile.open(kept) as tar:
            names = tar.getnames()
        self.assertIn("old/scratchpad/notes.md", names)
        self.assertFalse(any("node_modules" in n for n in names))
        # The notes folder itself is never treated as a session.
        again = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        self.assertEqual(again["pruned_count"], 0)
        self.assertTrue(os.path.exists(kept))

    def test_dry_run_changes_nothing(self) -> None:
        sess = self._session("old")
        res = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=True)
        self.assertEqual(res["pruned_count"], 1)
        self.assertTrue(os.path.isdir(sess))

    def test_recent_work_file_keeps_session_but_old_installs_do_not_count(self) -> None:
        sess = self._session("busy")
        _write(os.path.join(sess, "scratchpad", "today.md"), "fresh")
        res = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        self.assertEqual(res["pruned_count"], 0)
        self.assertTrue(os.path.isdir(sess))

    def test_fresh_empty_session_is_kept(self) -> None:
        sess = os.path.join(self.project, "just-started")
        os.makedirs(os.path.join(sess, "scratchpad"))
        res = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        self.assertEqual(res["pruned_count"], 0)
        self.assertTrue(os.path.isdir(sess))

    def test_recent_install_alone_does_not_keep_idle_session(self) -> None:
        sess = self._session("old-install")
        _write(os.path.join(sess, "scratchpad", "clone", "node_modules", "fresh", "a.js"), "z")
        res = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        self.assertEqual(res["pruned_count"], 1)
        self.assertFalse(os.path.exists(sess))

    def test_unpushed_dirty_and_remoteless_repos_hold_the_session(self) -> None:
        remote = os.path.join(self.tmp, "remote.git")
        os.makedirs(remote)
        _git(remote, "init", "--bare", "-q")
        cases = {}
        for name in ("unpushed", "dirty", "no-remote", "pushed"):
            sess = os.path.join(self.project, name)
            repo = os.path.join(sess, "scratchpad", "repo")
            os.makedirs(repo)
            _git(repo, "init", "-q")
            _write(os.path.join(repo, "a.txt"), "1")
            _git(repo, "add", "a.txt")
            _git(repo, "commit", "-qm", "init")
            if name != "no-remote":
                _git(repo, "remote", "add", "origin", remote)
                _git(repo, "push", "-q", "origin", f"HEAD:refs/heads/{name}")
                _git(repo, "fetch", "-q", "origin")
            if name == "unpushed":
                _write(os.path.join(repo, "b.txt"), "2")
                _git(repo, "add", "b.txt")
                _git(repo, "commit", "-qm", "local only")
            if name == "dirty":
                _write(os.path.join(repo, "a.txt"), "changed")
            _backdate(sess, 72)
            cases[name] = sess
        res = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        reasons = {os.path.basename(h["path"]): h["reason"] for h in res["held"]}
        self.assertTrue(reasons["unpushed"].startswith("unpushed-commits"))
        self.assertTrue(reasons["dirty"].startswith("dirty-tracked-changes"))
        self.assertTrue(reasons["no-remote"].startswith("commits-without-remote"))
        for name in ("unpushed", "dirty", "no-remote"):
            self.assertTrue(os.path.isdir(cases[name]), name)
        self.assertFalse(os.path.exists(cases["pushed"]))

    def test_sacred_live_and_sensitive_sessions_are_held(self) -> None:
        sacred = self._session("sacred")
        live = self._session("live")
        secret = self._session("secret")
        _write(os.path.join(secret, "scratchpad", ".env"), "TOKEN=x")
        _backdate(secret, 72)
        live_real = os.path.realpath(live)
        with mock.patch("disk_os.ephemeral.discover_live_proc_paths", return_value={live_real + "/scratchpad"}):
            res = prune_ephemeral_sessions(_policy(self.glob, sacred=(sacred,)), self.store, dry_run=False)
        reasons = {os.path.basename(h["path"]): h["reason"] for h in res["held"]}
        self.assertTrue(reasons["sacred"].startswith("L0"))
        self.assertEqual(reasons["live"], "live-process")
        self.assertTrue(reasons["secret"].startswith("sensitive-file"))
        for sess in (sacred, live, secret):
            self.assertTrue(os.path.isdir(sess))

    def test_symlinked_session_is_never_followed(self) -> None:
        outside = os.path.join(self.tmp, "outside")
        _write(os.path.join(outside, "precious.txt"), "do not delete")
        _backdate(outside, 72)
        os.symlink(outside, os.path.join(self.project, "link-session"))
        prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        self.assertTrue(os.path.exists(os.path.join(outside, "precious.txt")))


if __name__ == "__main__":
    unittest.main()
