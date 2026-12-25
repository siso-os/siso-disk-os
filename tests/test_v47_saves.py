"""INV-40 on real git repositories: unsaved work goes up by itself, the copy goes later, and undo brings back both."""
from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import time
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from unittest import mock

from disk_os import finished, saves
from disk_os.autopilot import save_unsaved
from disk_os.cli import main
from disk_os.fleet import LOCAL_ONLY
from tests.test_v29_lifecycle import git, write
from tests.test_v40_finished_copies import Copies

REAL_IS_PRIVATE = saves.is_private


@unittest.skipUnless(shutil.which("gitleaks"), "nothing is saved without gitleaks")
class Saves(Copies):
    def setUp(self) -> None:
        super().setUp()
        self.private = {self.remote: True}
        p = mock.patch("disk_os.saves.is_private", side_effect=lambda url: self.private.get(url, False))
        p.start()
        self.addCleanup(p.stop)
        self.policy = replace(self.policy, finished_copies={**self.policy.finished_copies, "saved_hours": 72}, tenant="siso")
        p = mock.patch("disk_os.archive.Policy.load", side_effect=lambda: self.policy)
        p.start()
        self.addCleanup(p.stop)
        self.issues = os.path.join(self.tmp, "issues.jsonl")

    def save(self, apply: bool = True, policy=None) -> dict:
        return save_unsaved(policy or self.policy, self.store, apply, self.issues)

    def work(self, name: str = "lane", idle: float = 100) -> str:
        """A copy with an unpushed commit, a changed file, a deleted one and a new one."""
        path = self.copy(name, push=False, land=False)
        write(os.path.join(path, "gone.txt"), "x")
        git(path, "add", ".")
        git(path, "commit", "-qm", "second")
        os.unlink(os.path.join(path, "gone.txt"))
        write(os.path.join(path, f"{name}.txt"), "changed")
        write(os.path.join(path, "new", "idea.md"), "new")
        self.idle(name, idle)
        return path

    def refs(self) -> list[str]:
        return [row for row in git(self.remote, "for-each-ref", "--format=%(refname)").split("\n") if row.startswith("refs/archive/")]

    def test_unsaved_work_goes_up_the_copy_goes_and_undo_brings_all_of_it_back(self) -> None:
        path = self.work()
        head, status = git(path, "rev-parse", "HEAD"), git(path, "status", "--porcelain", "-uall")
        self.idle("lane", 100)
        self.assertIn("not-on-the-remote", self.why(path))
        self.assertEqual(self.save(apply=False)["counts"]["saved"], 1)
        self.assertEqual(self.refs(), [], "a dry run pushes nothing")
        [row] = self.save()["saved"]
        self.assertEqual(self.refs(), [row["ref"]])
        self.assertEqual(git(self.remote, "show", f"{row['ref']}:new/idea.md"), "new")
        self.assertEqual(git(self.remote, "branch", "--list", "lane"), "", "a save is not a branch")
        [gone] = self.sweep()["removed"]
        self.assertFalse(os.path.lexists(path))
        finished.bring_back(gone["op_id"], self.store)
        self.assertEqual((git(path, "rev-parse", "HEAD"), git(path, "status", "--porcelain", "-uall")), (head, status))
        with open(os.path.join(path, "lane.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "changed")

    def test_undo_works_when_this_machine_has_forgotten_the_commits(self) -> None:
        path = self.work()
        self.save()  # it leaves no trace in the copy, or no copy would ever be old enough to go
        [gone] = self.sweep()["removed"]
        git(self.main, "branch", "-D", "lane")
        git(self.main, "reflog", "expire", "--expire=now", "--all")
        git(self.main, "gc", "--prune=now", "-q")
        finished.bring_back(gone["op_id"], self.store)
        self.assertEqual(git(path, "rev-parse", "HEAD"), gone["head_oid"])
        self.assertTrue(os.path.isfile(os.path.join(path, "new", "idea.md")))

    def test_a_copy_stays_when_it_changed_after_its_save_or_the_save_is_gone(self) -> None:
        path = self.work()
        self.save()
        later = replace(self.policy, finished_copies={**self.policy.finished_copies, "saved_hours": 101})
        self.assertEqual(self.why(path, policy=later), "saved-but-too-new")
        write(os.path.join(path, "later.txt"), "later")
        self.idle("lane", 100)
        self.assertIn("no-save-of-what-is-here-now", self.why(path))
        self.save()
        with mock.patch("disk_os.finished.same_files", return_value=False):
            self.assertIn("the-save-is-not-what-is-here", self.why(path))
        for ref in self.refs():
            git(self.remote, "update-ref", "-d", ref)
        self.assertIn("the-save-is-not-on-the-remote", self.why(path))

    def test_a_change_that_keeps_size_and_time_is_seen_before_the_copy_goes(self) -> None:
        path = self.work()
        self.save()
        changed = os.path.join(path, "lane.txt")
        st = os.stat(changed)
        with open(changed, "w", encoding="utf-8") as fh:
            fh.write("CHANGED")
        os.utime(changed, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.idle("lane", 100)
        saved = saves.load(self.store)
        saved[path]["shape"] = saves.look(path)["shape"]
        saves._write(self.store, saved)
        self.assertIn("the-save-is-not-what-is-here", self.why(path))

    def test_a_sparse_copy_is_saved_whole_and_what_is_only_staged_or_unstaged_too(self) -> None:
        path = self.copy("thin", idle=100)
        for name in ("kept/a.txt", "left-out/b.txt"):
            write(os.path.join(path, name), name)
        git(path, "add", ".")
        git(path, "commit", "-qm", "two folders")
        git(path, "sparse-checkout", "set", "kept")
        self.assertFalse(os.path.exists(os.path.join(path, "left-out")))
        write(os.path.join(path, "kept", "a.txt"), "edited")
        write(os.path.join(path, "kept", "staged.txt"), "staged")
        git(path, "add", "kept/staged.txt")
        [row] = self.save()["saved"]
        for name, text in (("kept/a.txt", "edited"), ("kept/staged.txt", "staged"), ("left-out/b.txt", "left-out/b.txt")):
            self.assertEqual(git(self.remote, "show", f"{row['ref']}:{name}"), text)

    def test_nothing_is_sent_twice_and_busy_work_waits_an_hour(self) -> None:
        path = self.work()
        self.save()
        self.assertEqual(self.save()["counts"].get("current"), 1)
        write(os.path.join(path, "now.txt"), "now")
        self.assertEqual(self.save()["counts"].get("waits"), 1)
        os.utime(os.path.join(path, "now.txt"), (time.time() - 3700,) * 2)
        self.assertEqual(self.save()["counts"].get("saved"), 1)
        self.assertEqual(len(self.refs()), 2)

    def test_a_public_repository_never_receives_work(self) -> None:
        path = self.work()
        self.private = {}
        found = self.save()
        self.assertEqual(self.refs(), [])
        self.assertEqual([row["path"] for row in found["not_saved"]], [path])
        with open(self.issues, encoding="utf-8") as fh:
            self.assertIn("work that GitHub does not have", fh.read())

    def test_work_on_a_public_repository_goes_to_the_private_one_the_policy_names(self) -> None:
        path, vault = self.work(), os.path.join(self.tmp, "vault.git")
        git(self.tmp, "init", "-q", "--bare", vault)
        self.private = {vault: True}
        with mock.patch.object(saves, "GITHUB", re.compile("(.*)")):
            policy = replace(self.policy, finished_copies={**self.policy.finished_copies, "save_to": {self.remote: vault}})
            [row] = self.save(policy=policy)["saved"]
            self.private = {}
            write(os.path.join(path, "more.txt"), "more")
            os.utime(os.path.join(path, "more.txt"), (time.time() - 9000,) * 2)
            self.assertIn("save_to-is-not-private", self.save(policy=policy)["not_saved"][0]["reason"])
            self.private = {vault: True}
            self.assertEqual(len(self.save(policy=policy)["saved"]), 1)
        self.assertEqual(self.refs(), [])
        self.assertEqual(git(vault, "show", f"{row['ref']}:new/idea.md"), "new")
        os.utime(path, (time.time() - 360000,) * 2)
        soon = replace(self.policy, finished_copies={**self.policy.finished_copies, "landed_hours": 1, "saved_hours": 2})
        [gone] = self.sweep(policy=soon)["removed"]
        finished.bring_back(gone["op_id"], self.store)
        self.assertTrue(os.path.isfile(os.path.join(path, "more.txt")))

    def vault(self, *keys: str) -> tuple[str, object]:
        """A private place for saves, and the policy that names it for these repositories."""
        vault = os.path.join(self.tmp, "vault.git")
        git(self.tmp, "init", "-q", "--bare", vault)
        self.private[vault] = True
        p = mock.patch.object(saves, "GITHUB", re.compile(r".*/([^/]+/[^/]+)"))
        p.start()
        self.addCleanup(p.stop)
        return vault, replace(self.policy, finished_copies={**self.policy.finished_copies, "save_to": dict.fromkeys(keys, vault)})

    def name(self) -> str:
        return "/".join(self.remote.split("/")[-2:])

    def test_a_private_repository_that_takes_no_push_saves_to_the_place_named_for_it(self) -> None:
        self.work()
        hook = os.path.join(self.remote, "hooks", "pre-receive")
        write(hook, "#!/bin/sh\necho 'This repository was archived so it is read-only.' >&2\nexit 1\n")
        os.chmod(hook, 0o755)
        self.assertIn("push failed", self.save()["not_saved"][0]["reason"])
        vault, policy = self.vault(self.name())
        [row] = self.save(policy=policy)["saved"]
        self.assertEqual(git(vault, "show", f"{row['ref']}:new/idea.md"), "new")
        self.assertEqual(self.save(policy=policy)["counts"].get("saved", 0), 0, "once is enough")

    def test_one_place_serves_every_public_repository_of_an_owner_and_nobody_elses(self) -> None:
        path = self.work()
        vault, other = self.vault("somebody/*")
        self.private[self.remote] = False
        self.assertIn("is-public", self.save(policy=other)["not_saved"][0]["reason"])
        policy = replace(other, finished_copies={**other.finished_copies, "save_to": {self.name().split("/")[0] + "/*": vault}})
        self.assertEqual([row["path"] for row in self.save(policy=policy)["saved"]], [path])
        self.assertEqual(self.refs(), [])

    def test_a_private_repository_keeps_its_own_saves_when_its_owner_has_a_place_for_public_ones(self) -> None:
        self.work()
        vault, policy = self.vault(self.name().split("/")[0] + "/*")
        self.assertEqual(len(self.save(policy=policy)["saved"]), 1)
        self.assertEqual((len(self.refs()), git(vault, "for-each-ref")), (1, ""))

    def test_an_origin_closed_for_pushes_is_respected_and_its_work_saved_elsewhere(self) -> None:
        self.work()
        git(self.main, "remote", "set-url", "--push", "origin", "closed:push-somewhere-else")
        self.assertIn("pushurl", self.save()["not_saved"][0]["reason"])
        vault, policy = self.vault(self.name())
        self.assertEqual(len(self.save(policy=policy)["saved"]), 1)
        self.assertEqual(self.refs(), [])

    def test_an_origin_that_is_gone_does_not_keep_the_work_here(self) -> None:
        path = self.work()
        vault, policy = self.vault(self.name())
        os.rename(self.remote, self.remote + ".gone")
        [row] = self.save(policy=policy)["saved"]
        self.assertEqual(git(vault, "rev-parse", f"{row['ref']}^"), git(path, "rev-parse", "HEAD"))

    def test_an_empty_submodule_folder_holds_nothing_and_a_full_one_stops_the_save(self) -> None:
        path = self.work()
        git(path, "update-index", "--add", "--cacheinfo", f"160000,{git(path, 'rev-parse', 'HEAD')},sub")
        git(path, "commit", "-qm", "pointer")
        os.makedirs(os.path.join(path, "sub"), exist_ok=True)
        write(os.path.join(path, "sub", "work.md"), "only here")
        self.idle("lane", 100)
        self.assertIn("gitlink", self.save()["not_saved"][0]["reason"])
        os.unlink(os.path.join(path, "sub", "work.md"))
        self.assertEqual(len(self.save()["saved"]), 1)

    def test_only_a_refusal_to_a_stranger_makes_a_repository_private(self) -> None:
        def says(rc: int, err: str):
            return mock.patch("disk_os.saves.subprocess.run", return_value=subprocess.CompletedProcess([], rc, "", err))
        with says(128, "fatal: could not read Username for 'https://github.com': terminal prompts disabled"):
            self.assertTrue(REAL_IS_PRIVATE("https://github.com/a/b.git"))
            self.assertTrue(REAL_IS_PRIVATE("git@github.com:a/b.git"))
            self.assertFalse(REAL_IS_PRIVATE("https://example.com/a/b.git"))
        with says(0, ""):
            self.assertFalse(REAL_IS_PRIVATE("https://github.com/a/b"))
        with says(128, "fatal: unable to access: Could not resolve host"):
            self.assertFalse(REAL_IS_PRIVATE("https://github.com/a/b"))

    def test_private_files_and_data_stay_and_so_does_their_copy(self) -> None:
        path = self.work()
        for name in (".env", "people.csv", "whatsapp-export/a.md", "talk.jsonl"):
            write(os.path.join(path, name), "x")
        self.idle("lane", 100)
        [row] = self.save()["saved"]
        held = git(self.remote, "ls-tree", "-r", "--name-only", row["ref"]).split("\n")
        self.assertEqual(sorted(held), sorted({"lane.txt", "new/idea.md", *held} - {".env", "people.csv", "whatsapp-export/a.md", "talk.jsonl"}))
        self.assertIn("holds-a-file-that-may-not-leave", self.why(path))

    KEY = "".join(("key = ", "gh", "p_", "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA1cD3eF5"))

    def test_a_new_file_with_a_secret_stays_and_the_rest_is_saved(self) -> None:
        path = self.work()
        write(os.path.join(path, "notes", "my key.md"), self.KEY)
        self.idle("lane", 100)
        [row] = self.save()["saved"]
        names = git(self.remote, "ls-tree", "-r", "--name-only", row["ref"]).split("\n")
        self.assertIn("new/idea.md", names)
        self.assertNotIn("my key.md", "".join(names))
        self.assertEqual(saves.load(self.store)[path]["held"], ["notes/my key.md"])
        self.assertIn("holds-a-file-that-may-not-leave", self.why(path))
        self.assertTrue(os.path.isfile(os.path.join(path, "notes", "my key.md")))

    def test_a_secret_in_a_changed_file_or_a_commit_stops_the_save(self) -> None:
        path = self.work()
        write(os.path.join(path, "lane.txt"), self.KEY)
        write(os.path.join(path, "notes.md"), self.KEY)
        self.idle("lane", 100)
        found = self.save()
        self.assertEqual(self.refs(), [])
        self.assertIn("gitleaks", found["not_saved"][0]["reason"])
        git(path, "add", "lane.txt")
        git(path, "commit", "-qm", "key")
        write(os.path.join(path, "lane.txt"), "gone again")
        self.idle("lane", 100)
        self.assertIn("gitleaks", self.save()["not_saved"][0]["reason"])
        self.assertEqual(self.refs(), [])

    def test_another_house_and_a_local_only_machine_send_nothing(self) -> None:
        self.work()
        with mock.patch.dict("disk_os.saves.HOUSE", {"save_never": [os.path.basename(self.remote).upper()]}):
            self.assertEqual(self.save()["counts"], {"nothing": 2})
        self.assertFalse(self.save(policy=replace(self.policy, profile=LOCAL_ONLY))["enabled"])
        self.assertFalse(self.save(policy=replace(self.policy, finished_copies={"landed_hours": 6}))["enabled"])
        self.assertEqual(self.refs(), [])

    def test_the_command_and_a_cleared_warning(self) -> None:
        path = self.work()
        self.private = {}
        self.save()
        self.private = {self.remote: True}
        self.save()
        with open(self.issues, encoding="utf-8") as fh:
            self.assertIn("RESOLVED", fh.read().upper())
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("disk_os.cli.Policy.load", return_value=self.policy):
            rc = main(["--state-db", self.store.db_path, "save"])
        self.assertEqual(rc, 0)
        self.assertIn("already on GitHub 1", out.getvalue())
        self.assertTrue(os.path.isdir(path))


if __name__ == "__main__":
    unittest.main()
