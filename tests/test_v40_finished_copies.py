"""INV-33 on real git repositories: a finished working copy goes by itself, anything else stays, and undo brings it back."""
from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import time
import unittest
from contextlib import closing, redirect_stdout
from dataclasses import replace
from unittest import mock

from disk_os import finished
from disk_os.autopilot import FINISHED_STAMP, report_big_folders, run_guard, sound_alarm
from disk_os.cli import main
from disk_os.holders import too_big
from disk_os.mutator import SafetyRefusal
from disk_os.policy import Policy
from disk_os.scanner import discover_service_referenced_paths
from tests.test_v29_lifecycle import V29Base, age, git, write

REAL_IN_USE, REAL_GIT = finished.in_use, finished.git_run


class Copies(V29Base):
    """A repository with a remote, working copies of it, and a sweep over them."""

    def setUp(self) -> None:
        super().setUp()
        self.used: set[str] = set()
        p = mock.patch("disk_os.finished.in_use", side_effect=lambda: set(self.used))
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch("disk_os.finished.discover_service_referenced_paths", return_value=set())
        p.start()
        self.addCleanup(p.stop)
        self.root = os.path.join(self.house, "_data", "worktrees", "siso")
        self.main = self.clone(os.path.join(self.root, "main"))
        self.policy = Policy(worktree_roots=(self.root,), policy_source="test", tenant="t",
                             finished_copies={"landed_hours": 6, "pushed_hours": 48, "rebuilt": [".out"]})

    def copy(self, name: str, *, push: bool = True, land: bool = True, idle: float = 7) -> str:
        path = os.path.join(self.root, name)
        git(self.main, "worktree", "add", "-q", "-b", name, path)
        write(os.path.join(path, f"{name}.txt"), name)
        git(path, "add", ".")
        git(path, "commit", "-qm", name)
        if push:
            git(path, "push", "-q", "-u", "origin", name)
        if land:
            git(self.main, "merge", "-q", "--no-ff", "-m", f"land {name}", name)
            git(self.main, "push", "-q", "origin", "main")
            git(self.main, "remote", "set-head", "origin", "main")
        self.idle(name, idle)
        return path

    def idle(self, name: str, hours: float) -> None:
        age(os.path.join(self.root, name), hours)
        age(os.path.join(self.main, ".git"), hours)

    def sweep(self, policy: Policy | None = None, apply: bool = True) -> dict:
        return finished.sweep(policy or self.policy, self.store, apply)

    def why(self, path: str, **kw) -> str:
        found = self.sweep(**kw)
        self.assertTrue(os.path.isdir(path), "the copy must still be there")
        self.assertEqual([row["path"] for row in found["removed"]], [])
        return next(row["reason"] for row in found["why"] if row["path"] == path)


class Finished(Copies):
    def test_a_landed_copy_goes_and_undo_brings_back_its_branch_and_commit(self) -> None:
        path = self.copy("done")
        write(os.path.join(path, "node_modules", "x", "key.pem"))  # an installer's file is nobody's secret
        write(os.path.join(path, "node_modules", "x", "index.js"))
        write(os.path.join(self.main, ".git", "info", "exclude"), ".out\n.next\n")
        outside = write(os.path.join(self.tmp, "elsewhere", ".env"))  # a linked folder is only a link here
        os.symlink(os.path.dirname(outside), os.path.join(path, ".out"))
        write(os.path.join(path, ".next"))
        self.idle("done", 7)
        head = git(path, "rev-parse", "HEAD")
        self.assertEqual([row["path"] for row in self.sweep(apply=False)["removed"]], [path])
        self.assertTrue(os.path.isdir(path), "a dry run removes nothing")
        [gone] = self.sweep()["removed"]
        self.assertFalse(os.path.lexists(path))
        self.assertTrue(os.path.isfile(outside))
        self.assertNotIn(path, git(self.main, "worktree", "list"))
        self.assertTrue(gone["landed"])
        self.store.acquire(path=self.main, owner_kind="agent", owner_id="x", ttl_s=60)  # the ledger is still usable
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["--state-db", self.store.db_path, "undo", gone["op_id"], "--json"])
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual(git(path, "rev-parse", "HEAD"), head)
        self.assertEqual(git(path, "rev-parse", "--abbrev-ref", "HEAD"), "done")

    def test_a_copy_whose_branch_was_deleted_after_a_squash_counts_as_landed(self) -> None:
        path = self.copy("squashed", land=False)
        git(self.remote, "update-ref", "refs/pull/7/head", git(path, "rev-parse", "HEAD"))
        git(self.remote, "update-ref", "-d", "refs/heads/squashed")
        [gone] = self.sweep()["removed"]
        self.assertTrue(gone["landed"])

    def test_the_commit_comes_back_when_only_the_remote_still_has_it(self) -> None:
        path = self.copy("far", land=False, idle=50)
        head = git(path, "rev-parse", "HEAD")
        [gone] = self.sweep()["removed"]
        git(self.main, "branch", "-D", "far")
        git(self.main, "update-ref", "-d", "refs/remotes/origin/far")
        git(self.main, "reflog", "expire", "--expire=now", "--all")
        git(self.main, "gc", "--prune=now", "-q")
        git(self.remote, "config", "uploadpack.allowAnySHA1InWant", "true")
        finished.bring_back(gone["op_id"], self.store)
        self.assertEqual(git(path, "rev-parse", "HEAD"), head)
        with self.assertRaises(Exception):
            finished.bring_back(gone["op_id"], self.store)

    def test_pushed_but_not_landed_waits_longer(self) -> None:
        path = self.copy("open", land=False, idle=7)
        self.assertEqual(self.why(path), "pushed-but-not-landed")
        self.idle("open", 47)
        self.assertEqual(self.why(path), "pushed-but-not-landed")
        self.assertEqual(self.why(path, policy=replace(self.policy, finished_copies={"landed_hours": 6})),
                         "pushed-but-not-landed")
        self.idle("open", 49)
        self.assertEqual(len(self.sweep()["removed"]), 1)

    def test_work_that_a_later_branch_took_in_waits_less_than_work_that_is_only_pushed(self) -> None:
        path = self.copy("part", land=False, idle=23)
        policy = replace(self.policy, finished_copies={**self.policy.finished_copies, "joined_hours": 24})
        git(self.main, "push", "-q", "origin", "part:same-place")
        self.idle("part", 25)
        self.assertEqual(self.why(path, policy=policy), "pushed-but-not-landed", "a second name is not a later branch")
        git(self.main, "switch", "-q", "-c", "round")
        git(self.main, "merge", "-q", "--no-ff", "-m", "join part", "part")
        git(self.main, "push", "-q", "origin", "round")
        git(self.main, "switch", "-q", "main")
        self.idle("part", 23)
        self.assertEqual(self.why(path, policy=policy), "joined-but-not-landed")
        self.idle("part", 25)
        self.assertEqual(self.why(path), "pushed-but-not-landed", "the rule is off until the policy names it")
        tip = git(self.remote, "rev-parse", "round")
        git(self.remote, "update-ref", "-d", "refs/heads/round")
        self.assertEqual(self.why(path, policy=policy), "pushed-but-not-landed", "the remote no longer has that branch")
        git(self.remote, "update-ref", "refs/heads/round", tip)
        [gone] = self.sweep(policy)["removed"]
        self.assertFalse(gone["landed"])
        finished.bring_back(gone["op_id"], self.store)
        self.assertEqual(git(path, "rev-parse", "--abbrev-ref", "HEAD"), "part")

    def test_its_own_branch_gone_further_is_not_a_later_branch(self) -> None:
        path = self.copy("mine-too", land=False, idle=25)
        head = git(path, "rev-parse", "HEAD")
        write(os.path.join(path, "more.txt"), "more")
        git(path, "add", ".")
        git(path, "commit", "-qm", "more")
        git(path, "push", "-q", "origin", "mine-too")
        git(path, "reset", "-q", "--hard", head)
        self.idle("mine-too", 25)
        policy = replace(self.policy, finished_copies={**self.policy.finished_copies, "joined_hours": 24})
        self.assertEqual(self.why(path, policy=policy), "pushed-but-not-landed")

    def test_what_is_not_on_the_remote_stays(self) -> None:
        path = self.copy("mine", push=False, land=False)
        self.assertEqual(self.why(path), "not-on-the-remote")

    def test_the_remote_is_asked_and_the_local_record_of_it_is_not_believed(self) -> None:
        path = self.copy("vanished", land=False, idle=50)
        git(self.remote, "update-ref", "-d", "refs/heads/vanished")
        self.assertIn(git(path, "rev-parse", "HEAD"), git(path, "rev-parse", "refs/remotes/origin/vanished"))
        self.assertEqual(self.why(path), "not-on-the-remote")
        os.rename(self.remote, self.remote + ".off")
        self.assertEqual(self.why(path), "the-remote-did-not-answer")

    def test_unsaved_work_and_anything_that_cannot_be_rebuilt_stays(self) -> None:
        path = self.copy("busy")
        for name, reason in (("new.txt", "unsaved-work"), ("README.md", "unsaved-work"), ("notes.log", "ignored-file"),
                             (".out/data/.env", "may-hold-a-secret"), (".out/x/.git/HEAD", "another-repository-inside"),
                             (".out/bare/HEAD", "another-repository-inside")):
            with self.subTest(name):
                write(os.path.join(self.main, ".git", "info", "exclude"), ".out/\n")
                if "bare" in name:
                    for folder in ("objects", "refs"):
                        os.makedirs(os.path.join(path, ".out", "bare", folder))
                write(os.path.join(path, name), "changed")
                self.idle("busy", 7)
                self.assertTrue(self.why(path).startswith(reason), self.why(path))
                if name == "README.md":
                    git(path, "checkout", "--", name)
                elif name.startswith(".out"):
                    git(path, "clean", "-ffdxq")
                else:
                    os.unlink(os.path.join(path, name))
                self.idle("busy", 7)
        write(os.path.join(path, ".out", "app.js"))
        git(path, "update-index", "--assume-unchanged", "README.md")
        self.idle("busy", 7)
        self.assertEqual(self.why(path), "git-was-told-to-overlook-a-file")
        git(path, "update-index", "--no-assume-unchanged", "README.md")
        git(path, "config", "status.showUntrackedFiles", "no")  # it must not hide a new file from us
        write(os.path.join(path, "new.txt"))
        self.idle("busy", 7)
        self.assertEqual(self.why(path), "unsaved-work")

    def test_a_copy_with_a_submodule_stays(self) -> None:
        path = self.copy("nested", push=False, land=False)
        head = git(path, "rev-parse", "HEAD").strip()
        git(path, "update-index", "--add", "--cacheinfo", f"160000,{head},tool")
        git(path, "commit", "-qm", "submodule")
        git(path, "push", "-q", "-u", "origin", "nested")
        git(self.main, "merge", "-q", "--ff-only", "nested")
        git(self.main, "push", "-q", "origin", "main")
        write(os.path.join(path, "tool", "notes.txt"), "git status does not show this")
        self.idle("nested", 7)
        self.assertEqual(self.why(path), "submodule:tool")

    def test_a_copy_somebody_uses_stays(self) -> None:
        path = self.copy("held")
        self.used = {os.path.join(path, "src", "a.js")}
        self.assertEqual(self.why(path), "a-process-uses-it")
        self.used = {path + "-2/a.js"}
        lease = self.store.acquire(path=path, owner_kind="agent", owner_id="somebody", ttl_s=600)
        self.assertEqual(self.why(path), "leased")
        self.store.settle(token=lease["token"])
        git(self.main, "worktree", "lock", path)
        self.assertEqual(self.why(path), "locked")
        git(self.main, "worktree", "unlock", path)
        with mock.patch("disk_os.finished.discover_service_referenced_paths", return_value={path + "/run.sh"}):
            self.assertEqual(self.why(path), "a-service-names-it")
        for name in ("MERGE_HEAD", "sequencer", "MERGE_AUTOSTASH"):
            paused = write(os.path.join(git(path, "rev-parse", "--absolute-git-dir"), name))
            self.assertEqual(self.why(path), "mid-merge", name)
            os.unlink(paused)

    def test_an_edit_git_was_told_to_skip_stays_and_a_sparse_copy_still_goes(self) -> None:
        path = self.copy("skipped")
        write(os.path.join(self.main, ".git", "info", "exclude"), "*.env\n")
        secret = write(os.path.join(path, ".out", "build.env"))  # git names the file itself here, not its folder
        self.idle("skipped", 7)
        self.assertEqual(self.why(path), "may-hold-a-secret:.out/build.env")
        os.unlink(secret)
        os.rmdir(os.path.dirname(secret))
        git(path, "update-index", "--skip-worktree", "README.md")
        write(os.path.join(path, "README.md"), "the only copy of this edit")
        self.idle("skipped", 7)
        self.assertEqual(git(path, "status", "--porcelain"), "", "git itself does not show the edit")
        self.idle("skipped", 7)
        self.assertEqual(self.why(path), "git-was-told-to-overlook-a-file")
        git(path, "update-index", "--no-skip-worktree", "README.md")
        git(path, "checkout", "--", "README.md")
        git(path, "sparse-checkout", "set", "--no-cone", "/README.md")
        self.idle("skipped", 7)
        self.assertIn("S skipped.txt", git(path, "ls-files", "-v"))
        self.assertEqual([row["path"] for row in self.sweep()["removed"]], [path])

    def test_a_copy_somebody_opens_after_the_first_look_stays(self) -> None:
        path = self.copy("late")
        with mock.patch("disk_os.finished.in_use", side_effect=[set(), {path}]):
            self.assertEqual(self.why(path), "a-process-uses-it")

    def test_a_copy_of_an_open_session_stays_and_a_question_that_fails_stops_everything(self) -> None:
        path = self.copy("talk")
        db = os.path.join(self.tmp, "sessions.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("CREATE TABLE s (path TEXT, closed INTEGER)")
            conn.execute("INSERT INTO s VALUES (?, 0)", (path,))
        ask = {"db": db, "query": "SELECT path FROM s WHERE closed = 0"}
        policy = replace(self.policy, finished_copies={**self.policy.finished_copies, "open_sessions": ask})
        self.assertEqual(self.why(path, policy=policy), "an-open-session-uses-it")
        for broken in ({**ask, "query": "SELECT nothing FROM s"}, {**ask, "db": db + ".gone"}):
            out = self.sweep(replace(self.policy, finished_copies={**self.policy.finished_copies, "open_sessions": broken}))
            self.assertIn("Nothing was touched", out["error"])
            self.assertTrue(os.path.isdir(path))
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE s SET closed = 1")
        self.assertEqual(len(self.sweep(policy)["removed"]), 1)

    def test_copies_in_a_scratch_folder_go_too_when_the_policy_names_it(self) -> None:
        scratch = os.path.join(self.house, "_data", "scratch")
        self.copy("placed")
        path = os.path.join(scratch, "run-1", "wt")
        os.makedirs(os.path.dirname(path))
        git(self.main, "worktree", "move", os.path.join(self.root, "placed"), path)
        age(path, 7)
        age(os.path.join(self.main, ".git"), 7)
        policy = replace(self.policy, scratch_roots=(scratch,))
        self.assertEqual(self.sweep(policy)["removed"], [])
        rule = {**self.policy.finished_copies, "more_roots": [scratch]}
        self.assertEqual([row["path"] for row in self.sweep(replace(policy, finished_copies=rule))["removed"]], [path])

    def test_a_copy_among_whole_clones_goes_and_the_clones_stay(self) -> None:
        clones = os.path.join(self.house, "Projects")
        whole, path = self.clone(os.path.join(clones, "siso")), os.path.join(clones, "review-1")
        self.copy("placed")
        git(self.main, "worktree", "move", os.path.join(self.root, "placed"), path)
        for old in (path, whole, os.path.join(self.main, ".git")):
            age(old, 7)
        found = self.sweep(replace(self.policy, primary_repo_roots=(clones,)))
        self.assertEqual([row["path"] for row in found["removed"]], [path])
        self.assertTrue(os.path.isdir(whole))

    def test_an_unreadable_list_of_open_files_is_not_an_empty_one(self) -> None:
        path = self.copy("blind")
        with mock.patch("disk_os.finished.in_use", side_effect=OSError("no lsof")):
            self.assertIn("Nothing was touched", self.sweep()["error"])
        self.assertTrue(os.path.isdir(path))
        os.makedirs(os.path.join(self.tmp, ".config", "systemd", "user", "odd.service"))  # it cannot be read as a file
        self.assertEqual(discover_service_referenced_paths(self.tmp), set())
        with self.assertRaises(OSError):
            discover_service_referenced_paths(self.tmp, strict=True)

    @unittest.skipIf(os.path.isdir("/proc"), "Linux reads /proc")
    def test_a_list_of_open_files_that_ended_with_an_error_is_not_believed(self) -> None:
        with open(os.path.join(self.tmp, "held"), "w", encoding="utf-8") as fh:
            self.assertIn(os.path.realpath(fh.name), REAL_IN_USE())
        with mock.patch("disk_os.finished.os.getuid", return_value=987654), self.assertRaises(subprocess.CalledProcessError):
            REAL_IN_USE()

    def test_used_lately_and_protected_copies_stay(self) -> None:
        path = self.copy("fresh", idle=5)
        self.assertTrue(self.why(path).startswith("used-lately"))
        self.idle("fresh", 7)
        write(os.path.join(path, "fresh.txt"), "fresh")  # the same bytes: git sees nothing, but somebody is at work
        self.assertTrue(self.why(path).startswith("used-lately"))
        self.assertTrue(os.path.isdir(self.main))
        self.assertEqual(self.sweep(replace(self.policy, finished_copies={}))["enabled"], False)

    def test_a_crash_in_the_middle_leaves_a_state_that_can_be_settled(self) -> None:
        path = self.copy("crash")
        with mock.patch.object(self.store, "update_intent", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.sweep()
        [row] = self.store.reconcile_crashed_intents()
        self.assertEqual(row["resolution"], "COPY_GONE")
        finished.bring_back(row["op_id"], self.store)
        self.assertTrue(os.path.isfile(os.path.join(path, "crash.txt")))

    def test_a_removal_cut_off_halfway_is_finished_by_the_next_sweep(self) -> None:
        path = self.copy("half")
        write(os.path.join(self.main, ".git", "info", "exclude"), ".out/\n")
        write(os.path.join(path, ".out", "app.js"))
        self.idle("half", 7)

        def dies(parent, name, *_):
            os.unlink(os.path.join(parent, name, "half.txt"))
            raise KeyboardInterrupt

        patch_target = "disk_os.finished.safe_rmdir_beneath" if os.sys.platform == "linux" else "disk_os.finished._posix_safe_rmdir_beneath"
        with mock.patch(patch_target, side_effect=dies), self.assertRaises(KeyboardInterrupt):
            self.sweep()
        self.assertFalse(os.path.lexists(path), "never half a copy where the whole one was")
        [aside] = [name for name in os.listdir(self.root) if name.startswith("half.going-")]
        self.assertEqual(self.store.reconcile_crashed_intents(), [], "the nightly run leaves it to the sweep")
        self.used = {os.path.join(self.root, aside, "x")}
        self.assertIn("half-removed", str(self.sweep()["why"]))
        self.used = set()
        self.sweep()
        self.assertEqual(sorted(os.listdir(self.root)), ["main"])
        self.assertNotIn("half", git(self.main, "worktree", "list"))
        [op] = [row["op_id"] for row in self.store.list_intents("REMOVED")]
        finished.bring_back(op, self.store)
        self.assertEqual(git(path, "status", "--porcelain", "--branch").splitlines()[0], "## half...origin/half")
        self.assertTrue(os.path.isfile(os.path.join(path, "half.txt")))

    def test_a_big_copy_is_deleted_a_little_at_a_time(self) -> None:
        path = self.copy("big")
        for number in range(250):
            write(os.path.join(path, "node_modules", "x", f"{number}.js"))
        self.idle("big", 7)
        with mock.patch("disk_os.finished.sys.platform", "darwin"), mock.patch("disk_os.fs_ops.DELETES_A_SECOND", 1), mock.patch("disk_os.fs_ops.time.sleep") as rest:
            [gone] = self.sweep()["removed"]
        self.assertEqual((gone["path"], os.path.lexists(path)), (path, False))
        pauses = [call.args[0] for call in rest.call_args_list if call.args[0] > 1]  # git's own waits are shorter
        self.assertEqual([round(pause, -1) for pause in pauses], [100, 100], "after every 100 files, for as long as they may take")

    def test_work_that_appears_at_the_last_moment_is_put_back(self) -> None:
        path = self.copy("race")

        def writes(repo, args, *rest, **kw):
            done = REAL_GIT(repo, args, *rest, **kw)
            if args[:2] == ["worktree", "move"] and args[2] == path:
                write(os.path.join(args[3], "late.txt"), "the only copy")
            return done

        with mock.patch("disk_os.finished.git_run", side_effect=writes):
            self.assertTrue(self.why(path).startswith("git-refused"))
        self.assertTrue(os.path.isfile(os.path.join(path, "late.txt")))
        self.assertEqual([row["state"] for row in self.store.list_intents()], ["ABORTED_PARTIAL"])

    def test_a_copy_deep_down_is_found_and_a_run_out_of_time_goes_on_at_the_next_guard(self) -> None:
        self.copy("placed")
        deep = os.path.join(self.root, "a", "b", "c", "d", "wt")
        os.makedirs(os.path.dirname(deep))
        git(self.main, "worktree", "move", os.path.join(self.root, "placed"), deep)
        age(deep, 7)
        age(os.path.join(self.main, ".git"), 7)
        out = finished.sweep(self.policy, self.store, True, budget_s=-1)
        self.assertEqual((out["removed"], out["stopped"]), ([], True))
        guard = lambda: run_guard(self.policy, self.store, floor_gib=1, apply=True, free_bytes=1 << 40)["finished"]  # noqa: E731
        with mock.patch("disk_os.finished.sweep", return_value=out):
            guard()
        self.assertEqual([row["path"] for row in guard()["removed"]], [deep], "no hour of waiting")

    def test_a_machine_short_of_space_waits_a_third_as_long(self) -> None:
        path = self.copy("lately")
        self.assertEqual(self.sweep(replace(self.policy, finished_copies={"landed_hours": 24}))["removed"], [])
        policy = replace(self.policy, finished_copies={"landed_hours": 18})
        guard = lambda free: run_guard(policy, self.store, floor_gib=30, free_bytes=free << 30)["finished"]  # noqa: E731
        self.assertEqual(guard(31)["removed"], [])
        self.assertEqual([row["path"] for row in guard(29)["removed"]], [path])
        self.assertEqual(finished.sooner(self.policy).finished_copies, {"landed_hours": 2, "pushed_hours": 16, "rebuilt": [".out"]})
        policy = replace(self.policy, finished_copies={"landed_hours": 6, "joined_hours": 24})
        self.assertEqual(finished.sooner(policy).finished_copies, {"landed_hours": 2, "joined_hours": 8})

    def test_undo_refuses_a_place_that_is_taken_and_can_be_tried_again(self) -> None:
        path = self.copy("taken")
        [gone] = self.sweep()["removed"]
        write(os.path.join(path, "other.txt"))
        with self.assertRaises(SafetyRefusal):
            finished.bring_back(gone["op_id"], self.store)
        os.unlink(os.path.join(path, "other.txt"))
        finished.bring_back(gone["op_id"], self.store)
        self.assertTrue(os.path.isfile(os.path.join(path, "taken.txt")))

    def test_the_guard_does_it_every_hour_and_every_six_with_plenty_of_room_and_says_when_it_cannot(self) -> None:
        path = self.copy("byitself")
        issues = os.path.join(self.tmp, "issues.jsonl")
        guard = lambda: run_guard(self.policy, self.store, floor_gib=1, apply=True, issues_path=issues, free_bytes=1 << 40)  # noqa: E731
        with mock.patch("disk_os.finished.in_use", side_effect=OSError("no lsof")):
            self.assertIn("issue", guard()["finished"])
        self.assertNotIn("finished", guard(), "once an hour is enough")
        stamp = os.path.join(os.path.dirname(self.store.db_path), FINISHED_STAMP)
        os.utime(stamp, (time.time() - 3700,) * 2)
        self.assertNotIn("finished", guard(), "there is room: every six hours")
        out = run_guard(replace(self.policy, aim_gib=1025), self.store, floor_gib=1, apply=True, issues_path=issues, free_bytes=1 << 40)
        self.assertEqual([row["path"] for row in out["finished"]["removed"]], [path])
        self.assertEqual(out["action"], "none")
        with open(issues, encoding="utf-8") as fh:
            self.assertEqual([json.loads(line)["status"] for line in fh], ["solved"])


class Alarm(V29Base):
    def test_it_tries_again_when_it_failed_and_is_ready_again_after_recovery(self) -> None:
        heard, gib = os.path.join(self.tmp, "heard"), 1024**3
        ok = Policy(policy_source="test", alarm={"below_gib": 25, "command": ["/bin/sh", "-c", f"cat >> '{heard}'"]})
        broken = replace(ok, alarm={**ok.alarm, "command": ["/bin/sh", "-c", "exit 3"]})
        missing = replace(ok, alarm={**ok.alarm, "command": ["~/no/such/program"]})
        told = [sound_alarm(policy, self.store, int(free * gib), "Biggest: x.") for policy, free in (
            (ok, 26), (broken, 24), (missing, 24), (ok, 24), (ok, 20), (ok, 26), (ok, 24), (ok, 30), (ok, 24), (Policy(), 1),
            (replace(ok, alarm={**ok.alarm, "below_gib": 0}), 1))]
        self.assertEqual([t and t.split(":")[0] for t in told],
                         [None, "not-sent", "not-sent", "sent", "told-already", None, "told-already", None, "sent", None, None])
        with open(heard, encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(text.count("24.0 GiB free, below the alarm at 25 GiB"), 2)
        self.assertIn("Biggest: x.", text)

    def test_it_rings_once_at_every_line_further_down_and_not_while_the_disk_swings(self) -> None:
        gib = 1024**3
        ok = Policy(policy_source="test", alarm={"below_gib": 25, "command": ["/bin/sh", "-c", "cat > /dev/null"]})
        told = [sound_alarm(ok, self.store, int(free * gib), "") for free in (22.5, 20, 19.9, 24, 19, 15, 14.9, 2, 1, 30, 20, 19.9)]
        once = "told-already"
        self.assertEqual(told, ["sent", once, "sent", once, once, once, "sent", "sent", "sent", None, "sent", "sent"])

    def test_the_note_of_an_older_version_counts_as_told_at_the_line(self) -> None:
        ok = Policy(policy_source="test", alarm={"below_gib": 25, "command": ["/bin/sh", "-c", "cat > /dev/null"]})
        write(os.path.join(os.path.dirname(self.store.db_path), "guard-alarm-told"), "Low disk on somewhere: 24.0 GiB free")
        self.assertEqual([sound_alarm(ok, self.store, int(free * 1024**3), "") for free in (21, 19)], ["told-already", "sent"])

    def test_an_alarm_that_could_never_ring_is_refused(self) -> None:
        for bad in ({"below_gib": 25}, {"command": ["x"]}, {"below_gib": "25", "command": ["x"]}, {"below_gib": 25, "command": "x"}):
            path = write(os.path.join(self.tmp, "policy.json"), json.dumps({"alarm": bad}))
            with self.assertRaises(ValueError):
                Policy.load(path)


class BigFolders(V29Base):
    def survey(self, *rows: tuple[str, float]) -> str:
        db = os.path.join(self.tmp, "index.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, ts INTEGER)")
            conn.execute("CREATE TABLE IF NOT EXISTS usage (snapshot_id INTEGER, kind TEXT, path TEXT, bytes INTEGER)")
            at = conn.execute("INSERT INTO snapshots (ts) VALUES (?)", (int(time.time()),)).lastrowid
            conn.executemany("INSERT INTO usage VALUES (?, ?, ?, ?)",
                             [(at, "folder" if path.startswith("/") else "free", path, int(gib * 2**30)) for path, gib in rows])
        return db

    def test_over_a_limit_and_without_an_owner_open_one_issue_each_and_close_by_themselves(self) -> None:
        h = self.home
        conf = write(os.path.join(self.tmp, "policy.json"), json.dumps({"owners": {
            "~/models": {"owner": "research", "limit_gib": 3}, "~/logs": "ops", "~/db": {"owner": "app"}}}))
        policy = Policy.load(conf)
        self.assertEqual(dict(policy.owners)[f"{h}/logs"], "ops")
        db = self.survey((f"{h}/models/a", 2), (f"{h}/models/b", 2), (f"{h}/logs", 9), (f"{h}/db", 9), (f"{h}/x/y/z", 2.5),
                         (f"{h}/small", 1), ("free", 50))
        issues = os.path.join(self.tmp, "issues.jsonl")
        self.store.acquire(path=os.makedirs(f"{h}/x/y") or f"{h}/x/y", owner_kind="agent", owner_id="somebody", ttl_s=600)
        found = report_big_folders(db, policy, self.store, issues)
        self.assertEqual([(row["path"], row["limit_gib"]) for row in found], [
            (f"{h}/models", 3.0), (f"{h}/logs", None), (f"{h}/db", None), (f"{h}/x/y", None)])
        self.assertEqual([row["owner"] for row in found], ["research", "ops", "app", "somebody"])
        self.survey((f"{h}/models/a", 2), (f"{h}/x/y/z", 2.5))
        self.assertEqual(len(report_big_folders(db, policy, self.store, issues)), 1)
        with open(issues, encoding="utf-8") as fh:
            self.assertEqual([json.loads(line)["status"] for line in fh], ["solved", "solved", "solved", "open"])
        with closing(sqlite3.connect(os.path.join(self.tmp, "empty.sqlite"))) as conn:
            self.assertEqual(too_big(conn, policy), [])

    def test_a_rule_without_hours_is_refused(self) -> None:
        for bad in ({"pushed_hours": 4}, {"landed_hours": 0}, {"landed_hours": 6, "pushed_hours": "9"}, {"landed_hours": True},
                    {"landed_hours": 6, "joined_hours": 0}):
            path = write(os.path.join(self.tmp, "policy.json"), json.dumps({"finished_copies": bad}))
            with self.assertRaises(ValueError):
                Policy.load(path)


if __name__ == "__main__":
    unittest.main()
