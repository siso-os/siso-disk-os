"""Real-FS tests for L1 ephemeral agent-session scratch reaping (ISS: 72 GB of idle Claude session scratch)."""
from __future__ import annotations

import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

from disk_os.ephemeral import NOTES_DIRNAME, _tags_on_a_remote, prune_ephemeral_sessions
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

    def _reap(self) -> dict[str, str]:
        """Clean once: why each session stayed."""
        res = prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        return {os.path.basename(h["path"]): h["reason"] for h in res["held"]}

    def _kept(self, archive: str) -> list[str]:
        with tarfile.open(os.path.join(self.project, NOTES_DIRNAME, archive)) as tar:
            return sorted(tar.getnames())

    def test_a_large_file_that_is_nowhere_else_is_never_lost(self) -> None:
        for name, bulk in (("some", 5), ("mostly", 1)):
            sess = self._session(name)
            _write(os.path.join(sess, "scratchpad", "recording.webm"), "r" * (2 << 20))
            _write(os.path.join(sess, "scratchpad", "clone", "node_modules", "big.js"), "y" * (bulk << 20))
            os.symlink("recording.webm", os.path.join(sess, "scratchpad", "latest"))
            _backdate(sess, 72)
        self.assertEqual(self._reap(), {"mostly": "large-files-nowhere-else:2 MiB"})
        self.assertEqual(self._kept("some.tar.gz"), [f"some/scratchpad/{name}" for name in ("latest", "notes.md", "recording.webm")])
        self.assertTrue(os.path.exists(os.path.join(self.project, "mostly", "scratchpad", "recording.webm")))

    def test_what_a_remote_holds_is_not_kept_again(self) -> None:
        remote, sess = os.path.join(self.tmp, "remote.git"), self._session("work")
        repo = os.path.join(sess, "scratchpad", "répo")
        for folder in (remote, repo):
            os.makedirs(folder)
        _git(remote, "init", "--bare", "-q")
        _git(repo, "init", "-q")
        for name, text in ((".gitignore", "*.log"), ("söurce.txt", "1"), ("overlooked.txt", "1"), ("run.log", "ignored")):
            _write(os.path.join(repo, name), text)
        if sys.platform == "linux":  # A Mac refuses this name.
            _write(os.path.join(repo, os.fsdecode(b"latin-\xe9.txt")), "1")
        _git(repo, "add", ".")
        _git(repo, "commit", "-qm", "all")
        _git(repo, "remote", "add", "origin", remote)
        _git(repo, "push", "-q", "origin", "HEAD:refs/heads/work")
        _git(repo, "fetch", "-q", "origin")
        _git(repo, "update-index", "--skip-worktree", "overlooked.txt")
        _write(os.path.join(repo, "overlooked.txt"), "changed, and git does not say so")
        _backdate(sess, 72)
        self.assertEqual(self._reap(), {})
        self.assertEqual([name.split("/", 2)[2] for name in self._kept("work.tar.gz")],
                         ["notes.md", "répo/overlooked.txt", "répo/run.log"])

    def test_a_test_browsers_cache_is_no_secret_but_its_other_databases_may_be(self) -> None:
        for name, where in (("cache", "GPUPersistentCache/v1/cache.db"), ("profile", "Default/logins.db")):
            sess = self._session(name)
            _write(os.path.join(sess, "scratchpad", "chrome", where), "database")
            _backdate(sess, 72)
        self.assertEqual(self._reap(), {"profile": "sensitive-file:logins.db"})
        self.assertFalse(os.path.exists(os.path.join(self.project, "cache")))

    def _pushed_repo(self, name: str) -> tuple[str, str]:
        """A session with a clean repo whose one branch is on a remote outside it."""
        remote, repo = os.path.join(self.tmp, f"{name}.git"), os.path.join(self.project, name, "repo")
        for folder in (remote, repo):
            os.makedirs(folder)
        _git(remote, "init", "--bare", "-q")
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "commit", "-q", "--allow-empty", "-m", "one")
        _git(repo, "remote", "add", "origin", remote)
        _git(repo, "push", "-q", "-u", "origin", "main")
        return remote, repo

    def test_a_release_whose_branch_is_gone_is_on_the_remote_through_its_tag(self) -> None:
        for name in ("tagged", "own-tag", "moved-tag", "no-answer", "beyond"):
            remote, repo = self._pushed_repo(name)
            _git(repo, "checkout", "-q", "--detach")
            _git(repo, "commit", "-q", "--allow-empty", "-m", "release")
            _git(repo, "tag", "-a", "v1", "-m", "v1")
            if name != "own-tag":
                _git(repo, "push", "-q", "origin", "v1")
            if name == "moved-tag":
                _git(repo, "commit", "-q", "--allow-empty", "-m", "later")
                _git(repo, "tag", "-f", "-a", "v1", "-m", "v1")
            if name == "no-answer":
                os.rename(remote, remote + ".away")
            if name == "beyond":
                _git(repo, "commit", "-q", "--allow-empty", "-m", "never pushed")
            _backdate(os.path.join(self.project, name), 72)
        self.assertEqual(self._reap(), {name: "unpushed-commits:repo" for name in ("own-tag", "moved-tag", "no-answer", "beyond")})
        self.assertFalse(os.path.exists(os.path.join(self.project, "tagged")))

    def test_asking_a_remote_never_opens_a_window(self) -> None:
        with mock.patch("disk_os.ephemeral.subprocess.run") as run:
            _tags_on_a_remote("/a/repo")
        for call in run.call_args_list:
            env = call.kwargs["env"]
            self.assertEqual((env["GIT_TERMINAL_PROMPT"], env["GIT_ASKPASS"]), ("0", "true"))
            self.assertIn("BatchMode=yes", env["GIT_SSH_COMMAND"])

    def test_a_remote_inside_the_session_is_kept_with_it(self) -> None:
        remote, repo = self._pushed_repo("inside")
        os.rename(remote, os.path.join(self.project, "inside", "store.git"))
        _git(repo, "remote", "set-url", "origin", "../store.git")
        _backdate(os.path.join(self.project, "inside"), 72)
        self.assertEqual(self._reap(), {})
        self.assertIn("inside/store.git/refs/heads/main", self._kept("inside.tar.gz"))

    def test_a_repo_without_a_remote_stays_when_any_commit_has_a_file(self) -> None:
        for name in ("stand-in", "a-file", "deleted-again", "left-behind"):
            repo = os.path.join(self.project, name, "repo")
            os.makedirs(repo)
            _git(repo, "init", "-q", "-b", "main")
            _git(repo, "commit", "-q", "--allow-empty", "-m", "nothing")
            if name != "stand-in":
                _write(os.path.join(repo, "work.txt"), "work")
                _git(repo, "add", ".")
                _git(repo, "commit", "-q", "-m", "work")
            if name == "deleted-again":
                _git(repo, "rm", "-q", "work.txt")
                _git(repo, "commit", "-q", "-m", "gone")
            if name == "left-behind":
                _git(repo, "reset", "-q", "--hard", "HEAD~1")
            _backdate(os.path.join(self.project, name), 72)
        self.assertEqual(self._reap(), {n: "commits-without-remote:repo" for n in ("a-file", "deleted-again", "left-behind")})

    def test_a_public_certificate_and_a_browsers_lists_are_no_secret(self) -> None:
        # Put together here, so that no scanner takes this file for one with a key in it.
        cert, key = ("-----BEGIN %s-----\nMII\n" % kind for kind in ("CERTIFICATE", "PRIVATE KEY"))
        for name, file, text in (("public", "certifi/cacert.pem", cert), ("lists", "Default/first_party_sets.db", "xyz"),
                                 ("empty", ".env", "\n\n"), ("short", ".env", "A=1"),
                                 ("both", "server.pem", cert + key), ("key", "key.pem", key), ("odd", "odd.pem", "no certificate")):
            _write(os.path.join(self._session(name), file), text)
            _backdate(os.path.join(self.project, name), 72)
        self.assertEqual(self._reap(), {"both": "sensitive-file:server.pem", "key": "sensitive-file:key.pem",
                                        "odd": "sensitive-file:odd.pem", "short": "sensitive-file:.env"})
        self.assertIn("public/certifi/cacert.pem", self._kept("public.tar.gz"))

    def test_a_session_that_came_back_keeps_both_archives(self) -> None:
        for _ in range(3):
            self._session("again")
            self.assertEqual(self._reap(), {})
        self.assertEqual(sorted(os.listdir(os.path.join(self.project, NOTES_DIRNAME))),
                         ["again.2.tar.gz", "again.3.tar.gz", "again.tar.gz"])

    def test_a_disk_too_full_for_the_archive_leaves_the_session(self) -> None:
        sess = self._session("old")
        with mock.patch.object(tarfile.TarFile, "add", side_effect=OSError(28, "No space left on device")):
            self.assertIn("No space left", self._reap()["old"])
        self.assertTrue(os.path.exists(os.path.join(sess, "scratchpad", "notes.md")))
        self.assertEqual(os.listdir(os.path.join(self.project, NOTES_DIRNAME)), [])

    def test_symlinked_session_is_never_followed(self) -> None:
        outside = os.path.join(self.tmp, "outside")
        _write(os.path.join(outside, "precious.txt"), "do not delete")
        _backdate(outside, 72)
        os.symlink(outside, os.path.join(self.project, "link-session"))
        prune_ephemeral_sessions(_policy(self.glob), self.store, dry_run=False)
        self.assertTrue(os.path.exists(os.path.join(outside, "precious.txt")))


if __name__ == "__main__":
    unittest.main()
