"""Unit tests for disk_os.dup_repos (the list of duplicate clones and misplaced copies)."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from disk_os.dup_repos import audit_duplicate_repos, normalize_remote_url
from disk_os.policy import Policy
os.environ.setdefault("SISO_MOVE_GUARD_DECISIONS", os.devnull)  # empty pin register; the guard has its own suite
os.environ.setdefault("SISO_MOVE_GUARD_ROOTS", "")  # never the real worktrees, which lead to other disks


def _git(cwd: str, *args: str) -> None:
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    subprocess.run(["git", "-C", cwd, *args], check=True, capture_output=True, text=True, env=env)


class DupReposTests(unittest.TestCase):
    def test_normalize_remote_url_unifies_ssh_and_https(self) -> None:
        self.assertEqual(
            normalize_remote_url("git@github.com:sisodias/siso-omarchy.git"),
            "github.com/sisodias/siso-omarchy",
        )
        self.assertEqual(
            normalize_remote_url("https://github.com/sisodias/siso-omarchy.git"),
            "github.com/sisodias/siso-omarchy",
        )
        self.assertEqual(
            normalize_remote_url("https://github.com/SISODIAS/siso-omarchy"),
            "github.com/sisodias/siso-omarchy",
        )

    def test_lists_clones_and_misplaced_copies_and_apply_removes_only_empty_folders(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))  # macOS spells its temp folder two ways
            origin, projects, lanes = root / "origin.git", root / "Projects", root / "worktrees"
            for folder in (origin, projects, lanes / "repo-a", lanes / "empty", lanes / "empty-but-kept"):
                folder.mkdir(parents=True)
            _git(str(origin), "init", "--bare")
            first, second = projects / "repo-a", projects / "repo-b"
            subprocess.run(["git", "clone", str(origin), str(first)], check=True, capture_output=True)
            (first / "a.txt").write_text("hello\n")
            _git(str(first), "add", "a.txt")
            _git(str(first), "commit", "-m", "init")
            _git(str(first), "push", "-u", "origin", "HEAD:main")
            subprocess.run(["git", "clone", str(origin), str(second)], check=True, capture_output=True)
            (projects / "another-name").symlink_to(first)
            lane, misplaced = lanes / "repo-a" / "old-clean", projects / "review-123"
            _git(str(first), "worktree", "add", "-b", "old-clean", str(lane), "origin/main")
            _git(str(first), "worktree", "add", "--detach", str(misplaced), "origin/main")
            two_days_ago = os.path.getmtime(str(first)) - 48 * 3600
            for path in (lane, misplaced):
                os.utime(str(path), (two_days_ago, two_days_ago))
            policy = Policy(primary_repo_roots=(str(projects),), worktree_roots=(str(lanes),),
                            sacred_paths=(str(lanes / "empty-but-kept"),), policy_source="test-explicit")

            check = audit_duplicate_repos(policy)
            self.assertEqual([[c["real_path"] for c in d["clones"]] for d in check["duplicate_clones"]],
                             [[str(first), str(second)]])
            self.assertEqual(check["rogue_primary_worktrees"], [str(misplaced)])
            self.assertEqual(check["empty_worktree_dirs"], [str(lanes / "empty")])
            self.assertTrue((lanes / "empty").exists())

            self.assertEqual(audit_duplicate_repos(policy, apply=True)["pruned_empty_dirs"], [str(lanes / "empty")])
            self.assertFalse((lanes / "empty").exists())
            for stays in (first, second, lane, misplaced, lanes / "empty-but-kept"):
                self.assertTrue(stays.exists(), stays)

if __name__ == "__main__":
    unittest.main()
