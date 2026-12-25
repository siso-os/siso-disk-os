"""Regression tests for Disk OS storage reclamation & safety fixes (v61)."""
from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from disk_os import atlas, autopilot, ephemeral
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


def _write(path: str, data: str | bytes = "x") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    kwargs = {} if isinstance(data, bytes) else {"encoding": "utf-8"}
    with open(path, mode, **kwargs) as fh:
        fh.write(data)


def _backdate(path: str, hours: float) -> None:
    ts = time.time() - hours * 3600.0
    for cur, dirs, files in os.walk(path, topdown=False):
        for name in files + dirs:
            os.utime(os.path.join(cur, name), (ts, ts), follow_symlinks=False)
    os.utime(path, (ts, ts))


class AtlasWorktreeHostDuplicateFixTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_clone_hosting_live_linked_worktrees_is_never_marked_github_duplicate(self) -> None:
        remote = os.path.join(self.tmp, "upstream.git")
        os.makedirs(remote)
        _git(remote, "init", "--bare", "-q")

        primary_clone = os.path.join(self.tmp, "projects", "demo")
        host_clone = os.path.join(self.tmp, "worktrees", "demo", "base-host")
        linked_wt = os.path.join(self.tmp, "worktrees", "demo", "feature-a")

        for repo in (primary_clone, host_clone):
            os.makedirs(repo)
            _git(repo, "init", "-q", "-b", "main")
            _write(os.path.join(repo, "README.md"), "hello\n")
            _git(repo, "add", ".")
            _git(repo, "commit", "-qm", "init")
            _git(repo, "remote", "add", "origin", "https://github.com/acme/demo.git")

        _git(host_clone, "worktree", "add", "-q", "-b", "feature-a", linked_wt)

        self.assertTrue(atlas._has_live_linked_worktrees(os.path.join(host_clone, ".git")))
        self.assertFalse(atlas._has_live_linked_worktrees(os.path.join(primary_clone, ".git")))

        policy = Policy(
            primary_repo_roots=(os.path.join(self.tmp, "projects"),),
            worktree_roots=(os.path.join(self.tmp, "worktrees"),),
            policy_source="test-policy",
        )
        repos = [
            {"path": primary_clone, "is_worktree": False, "is_bare": False, "has_linked_worktrees": False, "remote_key": "acme/demo"},
            {"path": host_clone, "is_worktree": False, "is_bare": False, "has_linked_worktrees": True, "remote_key": "acme/demo"},
        ]
        chosen = atlas._select_canonical_clones(repos, policy, repo_homes={"acme/demo": {"local_path": primary_clone}})
        self.assertEqual(chosen["acme/demo"], host_clone)

        # Even if canonical pointed elsewhere, a clone hosting live linked worktrees is NEVER GITHUB-DUPLICATE.
        classified = atlas._classify_git_checkout(
            {
                "path": host_clone,
                "is_worktree": False,
                "is_bare": False,
                "has_linked_worktrees": True,
                "remote_key": "acme/demo",
                "dirty": False,
                "head_pushed_hint": True,
                "physical_bytes": 1000,
                "mtime": int(time.time()),
                "pack_count": 1,
                "tmp_pack_bytes": 0,
            },
            policy,
            home=self.tmp,
            role_spec={},
            repo_homes={},
            data_map={},
            canonical_by_remote={"acme/demo": primary_clone},
            local_only=False,
            zones=("Z0_SACRED", "Z1_CORE_REPOS", "Z2_ACTIVE_WORK", "Z3_CACHES", "Z4_SCRATCH_TMP", "Z5_LOCAL_DURABLE"),
        )
        self.assertEqual(classified["provenance"], "GITHUB-CANONICAL")


class EphemeralBareRepoAndBulkHibernationTests(unittest.TestCase):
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

    def test_pushed_bare_mirror_in_session_is_not_held_as_large_files_nowhere_else(self) -> None:
        upstream = os.path.join(self.tmp, "upstream.git")
        src = os.path.join(self.tmp, "src")
        os.makedirs(upstream)
        os.makedirs(src)
        _git(upstream, "init", "--bare", "-q")
        _git(src, "init", "-q", "-b", "main")
        _write(os.path.join(src, "blob.bin"), os.urandom(2 << 20))
        _git(src, "add", ".")
        _git(src, "commit", "-qm", "big")
        _git(src, "remote", "add", "origin", upstream)
        _git(src, "push", "-q", "origin", "main")

        sess = os.path.join(self.project, "bare-mirror-sess")
        bare = os.path.join(sess, "scratchpad", "arch", "repo.git")
        os.makedirs(os.path.dirname(bare), exist_ok=True)
        subprocess.run(["git", "clone", "--bare", "-q", upstream, bare], check=True)
        _git(bare, "config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")
        _git(bare, "fetch", "-q", "origin")
        _backdate(sess, 72)

        policy = Policy(ephemeral_roots=(self.glob,), policy_source="test-policy")
        res = ephemeral.prune_ephemeral_sessions(policy, self.store, dry_run=False)
        self.assertEqual(res["held"], [])
        self.assertEqual(res["pruned_count"], 1)
        self.assertFalse(os.path.exists(sess))

    def test_held_idle_session_hibernates_bulk_cache_while_keeping_secrets_and_dirty_repo(self) -> None:
        sess = os.path.join(self.project, "held-with-cache")
        _write(os.path.join(sess, "scratchpad", "door.env"), "SECRET=keep-me\n")
        _write(os.path.join(sess, "scratchpad", "notes.md"), "important notes\n")
        _write(os.path.join(sess, "scratchpad", "h", ".cache", "models", "weights.bin"), b"0" * (2 << 20))
        _write(os.path.join(sess, "scratchpad", "app", "node_modules", "pkg", "bundle.js"), b"1" * (2 << 20))
        # Ensure a bulk dir containing a secret is NEVER hibernated (fail-closed).
        _write(os.path.join(sess, "scratchpad", "bad", ".cache", ".env"), "KEEP=secret\n")
        _write(os.path.join(sess, "scratchpad", "bad", ".cache", "big.bin"), b"2" * (2 << 20))
        _backdate(sess, 72)

        policy = Policy(ephemeral_roots=(self.glob,), policy_source="test-policy")
        dry = ephemeral.prune_ephemeral_sessions(policy, self.store, dry_run=True)
        self.assertEqual(dry["pruned_count"], 0)
        self.assertEqual(dry["hibernated_bulk_count"], 2)
        self.assertTrue(os.path.isdir(os.path.join(sess, "scratchpad", "h", ".cache")))

        app = ephemeral.prune_ephemeral_sessions(policy, self.store, dry_run=False)
        self.assertEqual(app["pruned_count"], 0)
        self.assertEqual(app["hibernated_bulk_count"], 2)
        self.assertGreaterEqual(app["hibernated_bulk_bytes"], 4 << 20)
        self.assertFalse(os.path.exists(os.path.join(sess, "scratchpad", "h", ".cache")))
        self.assertFalse(os.path.exists(os.path.join(sess, "scratchpad", "app", "node_modules")))
        # Protected artifacts stay 100% intact.
        self.assertTrue(os.path.isfile(os.path.join(sess, "scratchpad", "door.env")))
        self.assertTrue(os.path.isfile(os.path.join(sess, "scratchpad", "notes.md")))
        self.assertTrue(os.path.isfile(os.path.join(sess, "scratchpad", "bad", ".cache", ".env")))


class AutopilotDailyNativePruneTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = os.path.realpath(self._tmp.name)
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        self.addCleanup(self._tmp.cleanup)

    def test_native_prunes_run_once_per_day_even_when_not_escalated(self) -> None:
        policy = Policy(
            native_prunes=(("echo", "ok"),),
            policy_source="test-policy",
        )
        with mock.patch("disk_os.autopilot.run_native_prunes", return_value=[{"cmd": ["echo", "ok"], "status": "ok"}]) as m_np:
            r1 = autopilot.run_autopilot(
                policy,
                self.store,
                apply=True,
                escalated=False,
                file_issues=False,
                runs_path=os.path.join(self.tmp, "runs.jsonl"),
            )
            r2 = autopilot.run_autopilot(
                policy,
                self.store,
                apply=True,
                escalated=False,
                file_issues=False,
                runs_path=os.path.join(self.tmp, "runs.jsonl"),
            )
        self.assertEqual(m_np.call_count, 1)
        self.assertEqual(len(r1["summary"]["native_prunes"]), 1)
        self.assertEqual(r2["summary"]["native_prunes"], [])


if __name__ == "__main__":
    unittest.main()
