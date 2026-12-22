"""INV-34: many small git packs become one, and no object is lost."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from unittest import mock

from disk_os import packs
from disk_os.leases import LeaseStore
from disk_os.policy import Policy

WHO = {f"GIT_{who}_{what}": "t@t.invalid" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}


def git(repo: str, *args: str, text: str | None = None) -> str:
    return subprocess.run(["git", "-C", repo, *args], input=text, env={**os.environ, **WHO}, text=True, check=True,
                          capture_output=True).stdout.strip()


class GitPacks(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.repo = os.path.join(self.tmp, "repos", "r")
        self.git_dir = os.path.join(self.repo, ".git")
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        git(self.repo, "config", "gc.auto", "0")
        self.policy = Policy(git_garbage_roots=(os.path.dirname(self.repo),), policy_source="test")
        self.store = LeaseStore(os.path.join(self.tmp, "state.sqlite"), os.path.join(self.tmp, "ledgers"))
        few = mock.patch.object(packs, "MANY", 4)
        few.start()
        self.addCleanup(few.stop)

    def commits(self, count: int) -> None:
        """One pack for each commit, holding its whole history, as repeated downloads leave them."""
        for i in range(count):
            git(self.repo, "commit", "-q", "--allow-empty", "-m", str(i))
            git(self.repo, "pack-objects", "-q", "--revs", os.path.join(self.git_dir, "objects/pack/pack"), text="HEAD\n")

    def objects(self, repo: str | None = None) -> set[str]:
        out = git(repo or self.repo, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)", "--unordered")
        return set(out.splitlines())

    def merge(self, policy: Policy | None = None) -> dict:
        return packs.merge_small_packs(policy or self.policy, self.store, dry_run=False)

    def test_many_become_one_and_nothing_is_lost(self) -> None:
        self.commits(6)
        nobody = git(self.repo, "hash-object", "-w", "--stdin", text="on no branch")
        git(self.repo, "pack-objects", "-q", os.path.join(self.git_dir, "objects/pack/pack"), text=nobody + "\n")
        before = self.objects()
        self.assertEqual(packs.merge_small_packs(self.policy, None)["repos"][0]["packs"], 7)
        self.assertEqual(len(packs.small_packs(self.git_dir)), 7)
        done = self.merge()
        self.assertEqual([(r["packs"], r["packs_after"], r.get("error")) for r in done["repos"]], [(7, 1, None)])
        self.assertGreater(done["freed_bytes"], 0)
        self.assertEqual(self.objects(), before)
        self.assertIn(nobody, before)
        self.assertEqual(self.merge()["repos"], [])

    def test_a_great_many_go_in_rounds(self) -> None:
        self.commits(8)
        before = self.objects()
        with mock.patch.object(packs, "OBJECTS_A_ROUND", 12), \
                mock.patch.object(packs, "git_run", wraps=packs.git_run) as run:
            self.assertEqual(self.merge()["repos"][0]["packs_after"], 1)
        self.assertGreater(sum("repack" in c.args[1] for c in run.call_args_list), 1)
        self.assertEqual(self.objects(), before)

    def test_a_partial_copy_stays_one(self) -> None:
        self.commits(3)
        for key in ("uploadpack.allowFilter", "uploadpack.allowAnySHA1InWant"):
            git(self.repo, "config", key, "true")
        copy = os.path.join(self.tmp, "partial", "c")
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", f"file://{self.repo}", copy], check=True)
        git(copy, "config", "gc.auto", "0")
        for i in range(5):  # asked for a commit it lacks, git downloads the whole history again
            git(copy, "cat-file", "-e", git(self.repo, "commit-tree", "-p", "HEAD", "-m", f"new {i}", "HEAD^{tree}"))
        before, git_dir = self.objects(copy), os.path.join(copy, ".git")
        self.assertGreater(len(packs.small_packs(git_dir)), 5)
        policy = Policy(git_garbage_roots=(os.path.dirname(copy),), policy_source="test")
        with mock.patch.object(packs, "git_run", side_effect=lambda repo, args, **k: (
                0, b"git version 2.52.0", "") if args == ["version"] else self.fail(args) if "repack" in args else (0, b"0", "")):
            self.assertEqual(self.merge(policy)["repos"], [])
        if not packs._git_can(git_dir):
            self.skipTest("this git cannot merge the packs of a partial copy")
        self.assertEqual(self.merge(policy)["repos"][0]["packs_after"], 1)
        self.assertEqual(self.objects(copy), before)
        self.assertTrue([n for n in os.listdir(os.path.join(git_dir, "objects", "pack")) if n.endswith(".promisor")])

    def test_what_is_left_alone(self) -> None:
        self.commits(5)
        sacred = Policy(git_garbage_roots=self.policy.git_garbage_roots, sacred_paths=(self.repo,), policy_source="t")
        self.assertEqual(self.merge(sacred)["repos"], [])
        git(self.repo, "config", "--unset", "gc.auto")  # git tidies this one itself
        with mock.patch.dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull):
            self.assertEqual(self.merge()["repos"], [])
        git(self.repo, "config", "gc.auto", "0")
        with mock.patch.object(packs, "SPARE", 1 << 62):
            row = self.merge()["repos"][0]
        self.assertEqual((row["packs_after"], row["freed_bytes"]), (5, 0))
        self.assertIn("too little free space", row["error"])
        kept = sorted(packs.small_packs(self.git_dir))[:2]
        for name in kept:
            open(os.path.join(self.git_dir, "objects/pack", name[:-5] + ".keep"), "w").close()
        self.assertEqual(self.merge()["repos"], [])
        with mock.patch.object(packs, "MANY", 3):
            self.merge()
        for name in kept:
            self.assertTrue(os.path.exists(os.path.join(self.git_dir, "objects/pack", name)))


if __name__ == "__main__":
    unittest.main()
