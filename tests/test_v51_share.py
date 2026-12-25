"""INV-41 on real git repositories and a real disk that can share: a new copy starts small, an old one becomes small, and
nothing anybody can see in either of them changes."""
from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing, redirect_stdout
from dataclasses import replace
from unittest import mock

from disk_os import share
from disk_os.autopilot import run_guard
from disk_os.cli import main
from disk_os.clones import physical_key
from disk_os.dedupe import _Skip
from disk_os.policy import Policy
from tests.test_v29_lifecycle import git, write
from tests.test_v40_finished_copies import Copies

BORN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "born")
BIG = "a line of a source file\n" * 4000


def _sharing_folder() -> str | None:
    """The first folder here whose disk can share blocks: /tmp often lies in memory."""
    for folder in (tempfile.gettempdir(), os.path.expanduser("~/.cache"), os.path.dirname(BORN)):
        if not os.path.isdir(folder):
            continue
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            one, two = (write(os.path.join(tmp, name), BIG) or os.path.join(tmp, name) for name in ("one", "two"))
            try:
                share._one(one, two, os.lstat(two), True)
                return folder
            except (_Skip, OSError):
                continue
    return None


PLACE = _sharing_folder()


@unittest.skipUnless(PLACE, "no disk here can share blocks")
class Share(Copies):
    def setUp(self) -> None:
        p = mock.patch("tempfile.tempdir", PLACE)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()
        for name in ("big.txt", "deep/er/big.txt"):
            write(os.path.join(self.main, name), name + BIG)
        write(os.path.join(self.main, "small.txt"), "small")
        git(self.main, "add", ".")
        git(self.main, "commit", "-qm", "big files")
        self.policy = replace(self.policy, share={"roots": [self.root]})

    def add(self, name: str) -> str:
        path = os.path.join(self.root, name)
        git(self.main, "worktree", "add", "-q", "-b", name, path)
        return path

    def old(self, *copies: str, hours: float = 5, folders: list[str] | None = None) -> None:
        """Every file, folder and index of these copies was last touched some hours ago."""
        then = time.time() - hours * 3600
        for copy in (*copies, *(folders or ())):
            for cur, _dirs, files in os.walk(copy, topdown=False):
                for path in [os.path.join(cur, name) for name in files] + [cur]:
                    os.utime(path, (then, then))
            if copy in copies:
                os.utime(share._index(copy), (then, then))

    def one_on_disk(self, name: str, *copies: str) -> bool:
        paths = [os.path.join(copy, name) for copy in copies]
        for path in paths:  # a file has no place on the disk before it is written out
            with open(path, "rb") as fh:
                os.fsync(fh.fileno())
        keys = {physical_key(path) for path in paths}
        return len(keys) == 1 and None not in keys

    def switch_on(self, script: str = BORN) -> None:
        folder = os.path.join(self.home, "config", "siso-disk")
        os.makedirs(folder)
        with open(os.path.join(folder, "policy.json"), "w", encoding="utf-8") as fh:
            json.dump({"worktree_roots": [self.root], "share": {"roots": [self.root]}}, fh)
        os.makedirs(os.path.join(self.home, "config", "git"))
        write(os.path.join(self.home, "config", "git", "config"), "")
        share.hook(True, script)

    def seen(self, copy: str) -> dict:
        """What a person, Git or Disk OS can see of a copy: names, contents, modes and times."""
        out = {}
        for cur, _dirs, files in os.walk(copy):
            for path in [os.path.join(cur, name) for name in files] + [cur]:
                st = os.lstat(path)
                with open(path, "rb") if os.path.isfile(path) else open(os.devnull, "rb") as fh:
                    out[path] = (st.st_mode, st.st_mtime_ns, st.st_size if os.path.isfile(path) else 0, fh.read())
        return out

    # -- a new copy ----------------------------------------------------------------------------------------
    def test_a_copy_git_makes_shares_its_files_from_the_start(self) -> None:
        self.switch_on()
        first, second = self.add("first"), self.add("second")
        self.assertTrue(self.one_on_disk("big.txt", first, second))
        self.assertTrue(self.one_on_disk("deep/er/big.txt", first, second))
        self.assertEqual(git(second, "status", "--porcelain"), "")
        with closing(sqlite3.connect(os.path.join(self.home, "state", "siso-disk", "share.sqlite"))) as db:
            self.assertEqual(db.execute("SELECT files, shared FROM births ORDER BY rowid").fetchall(), [(2, 0), (2, 2)])

    def births(self) -> int:
        path = os.path.join(self.home, "state", "siso-disk", "share.sqlite")
        if not os.path.exists(path):
            return 0
        with closing(sqlite3.connect(path)) as db:
            return db.execute("SELECT count(*) FROM births").fetchone()[0]

    def test_a_sparse_copy_made_in_two_steps_shares_too(self) -> None:
        self.switch_on()
        first, second = self.add("first"), os.path.join(self.root, "second")
        git(self.main, "worktree", "add", "-q", "--no-checkout", "--detach", second, "main")
        git(second, "sparse-checkout", "set", "--cone", "deep")
        self.assertEqual(self.births(), 1)
        git(second, "checkout", "-q", "--detach")
        self.assertTrue(self.one_on_disk("deep/er/big.txt", first, second))
        self.assertEqual((self.births(), git(second, "status", "--porcelain")), (2, ""))
        git(second, "checkout", "-q", "-b", "other")
        self.assertEqual(self.births(), 2)

    def test_a_copy_from_before_is_not_new_at_its_next_checkout(self) -> None:
        first = self.add("first")
        os.utime(os.path.join(git(first, "rev-parse", "--absolute-git-dir").strip(), "commondir"), (1, 1))
        self.switch_on()
        git(first, "checkout", "-q", "-b", "other")
        self.assertEqual(self.births(), 0)

    def test_a_change_in_one_copy_stays_there(self) -> None:
        self.switch_on()
        first, second = self.add("first"), self.add("second")
        with open(os.path.join(second, "big.txt"), "r+", encoding="utf-8") as fh:
            fh.write("CHANGED")
        with open(os.path.join(first, "big.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "big.txt" + BIG)

    def test_making_a_copy_never_fails_because_of_this(self) -> None:
        broken = os.path.join(self.tmp, "broken")
        write(broken, "#!/bin/sh\nexit 7\n")
        os.chmod(broken, 0o755)
        self.switch_on(broken)
        self.assertTrue(os.path.isfile(os.path.join(self.add("first"), "big.txt")))
        share.hook(True, os.path.join(self.tmp, "not there"))
        self.assertTrue(os.path.isfile(os.path.join(self.add("second"), "big.txt")))
        share.hook(False, BORN)
        self.assertEqual(share.hook(False, BORN), "")

    def test_the_hook_still_works_after_an_update(self) -> None:
        self.switch_on()
        installed = os.path.join(self.home, ".local", "share", "siso-disk")
        os.makedirs(os.path.dirname(installed))
        os.symlink(os.path.dirname(os.path.dirname(BORN)), installed)
        said = io.StringIO()
        with redirect_stdout(said):
            self.assertEqual(main(["share", "--hook", "on"]), 0)
        self.assertIn(share.HOOK, said.getvalue())
        self.assertIn(os.path.join(installed, "bin", "born"), git(self.main, "config", "--global", f"hook.{share.HOOK}.command"))

    def test_a_new_copy_never_waits_long_and_large_files_go_first(self) -> None:
        write(os.path.join(self.main, "huge.txt"), BIG * 9)
        git(self.main, "add", ".")
        git(self.main, "commit", "-qm", "huge")
        first, second = self.add("first"), self.add("second")
        share.born(first, self.policy, self.store)
        clock = iter([0.0, 0.0, 99.0, 99.0, 99.0])
        with mock.patch("disk_os.share.time.monotonic", side_effect=lambda: next(clock)):
            done = share.born(second, self.policy, self.store)
        self.assertEqual((done["shared"], done["later"]), (1, True))
        self.assertTrue(self.one_on_disk("huge.txt", first, second))

    def test_an_ordinary_checkout_and_a_copy_elsewhere_are_left_alone(self) -> None:
        self.switch_on()
        first = self.add("first")
        git(first, "checkout", "-q", "-b", "other")
        away = os.path.join(self.tmp, "away")
        git(self.main, "worktree", "add", "-q", "-b", "away", away)
        self.assertFalse(self.one_on_disk("big.txt", first, away))
        with closing(sqlite3.connect(os.path.join(self.home, "state", "siso-disk", "share.sqlite"))) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM births").fetchone(), (1,))

    # -- the copies that were there already ----------------------------------------------------------------
    def test_old_copies_share_and_nothing_visible_changes(self) -> None:
        first, second = self.add("first"), self.add("second")
        self.old(self.main, first, second)
        before = self.seen(first), self.seen(second), [share._stamp(share._index(copy)) for copy in (first, second)]
        self.assertFalse(self.one_on_disk("big.txt", first, second))
        out = share.sweep(self.policy, self.store, apply=True)
        self.assertEqual((out["shared"], out["errors"], out["skipped"]), (4, [], {}))
        self.assertTrue(self.one_on_disk("big.txt", self.main, first, second))
        after = self.seen(first), self.seen(second), [share._stamp(share._index(copy)) for copy in (first, second)]
        self.assertEqual(before, after)
        for copy in (first, second):
            self.assertEqual(git(copy, "status", "--porcelain"), "")
        self.old(self.main, first, second)
        share.sweep(self.policy, self.store, apply=True)
        self.assertEqual(share.sweep(self.policy, self.store, apply=True)["unchanged"], 3)

    def builds(self) -> tuple[str, str]:
        """Two copies that each hold the same package and the same build."""
        write(os.path.join(self.main, ".gitignore"), "node_modules\n.out\nsecrets\n")
        git(self.main, "add", ".")
        git(self.main, "commit", "-qm", "ignore what a build makes")
        copies = self.add("first"), self.add("second")
        for copy in copies:
            for name in ("node_modules/pkg/index.js", "app/.out/dist/app.js", "app/.out/pool/data/base/1", "secrets/notes.md",
                         "app/.out/.env.local", "app/.out/state.sqlite"):
                write(os.path.join(copy, name), "x" + BIG)
            write(os.path.join(copy, "app/.out/pool/data/PG_VERSION"), "18")
            write(os.path.join(copy, "app/.out/dist/name.js"), os.path.basename(copy)[0] + BIG)
            os.chmod(os.path.join(copy, "app/.out/dist/app.js"), 0o755)
        return copies

    def test_packages_and_build_output_share_too_when_the_policy_names_their_folders(self) -> None:
        first, second = self.builds()
        self.old(self.main, first, second)
        names = "node_modules/pkg/index.js", "app/.out/dist/app.js"
        share.sweep(self.policy, self.store, apply=True)
        self.assertFalse(self.one_on_disk(names[0], first, second), "nobody asked for it")
        policy = replace(self.policy, share={"roots": [self.root], "built": ["node_modules", ".out"]})
        looks = [os.lstat(os.path.join(second, name)) for name in (*names, "app/.out/dist", "app/.out")]
        with mock.patch("disk_os.share.time.time", return_value=time.time() + 7200):
            out = share.sweep(policy, self.store, apply=True)
        for name in names:
            self.assertTrue(self.one_on_disk(name, first, second), name)
        for name in ("app/.out/pool/data/base/1", "secrets/notes.md", "app/.out/.env.local", "app/.out/dist/name.js"):
            self.assertFalse(self.one_on_disk(name, first, second), name)
        with open(os.path.join(second, "app/.out/dist/name.js"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "s" + BIG)
        after = [os.lstat(os.path.join(second, name)) for name in (*names, "app/.out/dist", "app/.out")]
        self.assertEqual([(st.st_mode, st.st_mtime_ns, st.st_size) for st in looks[:2]], [(st.st_mode, st.st_mtime_ns, st.st_size) for st in after[:2]])
        self.assertEqual([st.st_mtime_ns for st in looks[2:]], [st.st_mtime_ns for st in after[2:]])
        self.assertEqual(out["errors"], [])

    @unittest.skipUnless(sys.platform == "darwin", "on Linux the file itself stays, whoever has it open")
    def test_a_build_from_just_now_is_left_alone_whatever_time_its_files_carry(self) -> None:
        first, second = self.builds()
        self.old(self.main, first, second)
        policy = replace(self.policy, share={"roots": [self.root], "built": ["node_modules", ".out"]})
        out = share.sweep(policy, self.store, apply=True)
        self.assertFalse(self.one_on_disk("app/.out/dist/app.js", first, second))
        self.assertGreater(out["skipped"]["just-changed"], 1)

    def test_a_new_build_is_seen_though_no_tracked_file_changed(self) -> None:
        first, second = self.builds()
        policy = replace(self.policy, share={"roots": [self.root], "built": ["node_modules", ".out"]})
        self.old(self.main, first, second)
        with mock.patch("disk_os.share.time.time", return_value=time.time() + 7200):
            for _ in range(2):
                share.sweep(policy, self.store, apply=True)
            self.assertEqual(share.sweep(policy, self.store, apply=True)["unchanged"], 3)
            write(os.path.join(second, "app/.out/receipt.json"), "{}")
            self.assertEqual(share.sweep(policy, self.store, apply=True)["unchanged"], 2)

    def test_places_that_are_gone_are_forgotten(self) -> None:
        first = self.add("first")
        write(os.path.join(first, "only.txt"), "only here" + BIG)
        git(first, "add", ".")
        self.old(self.main, first)
        share.sweep(self.policy, self.store, apply=True)
        with closing(share.Book(self.store).db) as db:
            before = db.execute("SELECT count(*) FROM seen").fetchone()[0]
        git(self.main, "worktree", "remove", "--force", first)
        share.sweep(self.policy, self.store, apply=True)
        with closing(share.Book(self.store).db) as db:
            self.assertLess(db.execute("SELECT count(*) FROM seen").fetchone()[0], before)

    def test_every_copy_gets_its_turn_though_time_runs_out(self) -> None:
        copies = {self.main, *(self.add(name) for name in ("a", "b", "c"))}
        self.old(*copies)
        first = set()
        for _ in range(60):
            with mock.patch("disk_os.share.share_copy", side_effect=lambda copy, *rest, **more: first.add(copy) or {
                    "shared": 0, "shared_bytes": 0, "already": 0, "skipped": {}, "later": True}), \
                    mock.patch("disk_os.share.time.monotonic", side_effect=[0.0, 0.0, 999.0]):  # room for one copy only
                self.assertTrue(share.sweep(self.policy, self.store, apply=True)["stopped"])
        self.assertEqual(first, copies)

    def test_a_preview_changes_nothing(self) -> None:
        first = self.add("first")
        self.old(self.main, first)
        for _ in range(2):  # it remembers nothing either
            self.assertEqual(share.sweep(self.policy, self.store)["shared"], 2)
        self.assertFalse(self.one_on_disk("big.txt", self.main, first))

    def test_a_changed_file_is_not_shared_though_git_calls_it_the_same(self) -> None:
        first, second = self.add("first"), self.add("second")
        changed = "BIG.TXT" + BIG  # as long as the original
        write(os.path.join(second, "big.txt"), changed)
        self.old(self.main, first, second)
        share.sweep(self.policy, self.store, apply=True)
        with open(os.path.join(second, "big.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), changed)
        self.assertFalse(self.one_on_disk("big.txt", first, second))

    def test_a_protected_copy_lends_its_files_and_is_never_written(self) -> None:
        first = self.add("first")
        self.old(self.main, first)
        self.policy = replace(self.policy, sacred_paths=(first,))
        inode = os.lstat(os.path.join(first, "big.txt")).st_ino
        with mock.patch("disk_os.share._one", side_effect=share._one) as one:
            share.sweep(self.policy, self.store, apply=True)
        self.assertNotIn(first, {call.args[1][:len(first)] for call in one.call_args_list})
        self.assertEqual(os.lstat(os.path.join(first, "big.txt")).st_ino, inode)

    @unittest.skipUnless(sys.platform == "darwin", "on Linux the file itself stays, whoever has it open")
    def test_a_file_that_may_be_written_to_now_is_left_alone(self) -> None:
        write(os.path.join(self.main, "store.sqlite"), BIG)
        git(self.main, "add", ".")
        git(self.main, "commit", "-qm", "a database")
        second = self.add("second")
        self.old(self.main, second)
        os.utime(os.path.join(second, "big.txt"))
        self.used = {os.path.join(second, "deep/er/big.txt")}
        # The sweep takes copies in a random order. Taken second-first, main's old files would share from second, so main
        # goes first: it is the source, and what this test asks about is second.
        main = os.path.realpath(self.main)
        with mock.patch("disk_os.share.random.shuffle", lambda copies: copies.sort(key=lambda copy: copy != main)):
            out = share.sweep(self.policy, self.store, apply=True)
        self.assertEqual((out["shared"], out["skipped"]), (0, {"just-changed": 1, "may-be-open": 2}))

    def test_the_guard_does_it_once_an_hour(self) -> None:
        first = self.add("first")
        self.old(self.main, first)
        policy = replace(self.policy, finished_copies={})
        with mock.patch("disk_os.autopilot.reap_orphaned_headless_browsers", return_value={"detected_count": 0}):
            runs = [run_guard(policy, self.store, floor_gib=0.0, apply=True, issues_path=os.path.join(self.tmp, "i.jsonl")) for _ in range(2)]
        self.assertEqual([run.get("share", {}).get("shared") for run in runs], [2, None])

    def work_folders(self) -> tuple[Policy, str]:
        """Scratch as agents leave it: no repository, no fixed place, the same large things under other names."""
        area = os.path.join(self.home, "scratch")
        film, code = "a film\n" * 30000, "code\n" * 30000
        for name, text in {
            "one/film.y4m": film, "one/page/film-9dd2.y4m": film, "two/copied.git/objects/pack/p.pack": film, "two/build/app.js": code,
            "three/deep/app.js": code, "three/other.js": code[:70000] + "X" + code[70001:], "three/short.js": code[:60000], "two/short.js": code[:60000],
            "one/.env.local": film, "one/store.sqlite": film, "two/pg/base/1": film, "two/pg/PG_VERSION": "18", "kept/film.y4m": film,
            "two/.git/film": film,
        }.items():
            write(os.path.join(area, name), text)
        os.chmod(os.path.join(area, "two/copied.git/objects/pack/p.pack"), 0o444)
        self.old(folders=[area])
        return replace(self.policy, share={"roots": [self.root], "folders": [area]}, sacred_paths=(os.path.join(area, "kept"),)), area

    def test_a_large_file_is_stored_once_wherever_it_lies_and_whatever_it_is_called(self) -> None:
        policy, area = self.work_folders()
        before = self.seen(area)
        alone = ("one/.env.local", "one/store.sqlite", "two/pg/base/1", "kept/film.y4m", "two/.git/film", "three/other.js", "three/short.js")
        inodes = [os.lstat(os.path.join(area, name)).st_ino for name in alone]
        later = time.time() + 7200  # the files were made just now, whatever time they carry
        with mock.patch("disk_os.share.time.time", return_value=later):
            could = share.anywhere(policy)
            self.assertFalse(self.one_on_disk("app.js", os.path.join(area, "two/build"), os.path.join(area, "three/deep")), "only a preview")
            did = share.anywhere(policy, apply=True)
            again = share.anywhere(policy, apply=True)
        self.assertEqual((could["shared"], did["shared"], did["shared_bytes"]), (3, 3, could["shared_bytes"]))
        self.assertGreater(did["shared_bytes"], 2 * 210000 + 150000 - 1)
        self.assertEqual((again["shared"], again["already"], again["shared_bytes"]), (0, 3, 0))
        films = {physical_key(os.path.join(area, name)) for name in ("one/film.y4m", "one/page/film-9dd2.y4m", "two/copied.git/objects/pack/p.pack")}
        self.assertEqual(len(films), 1)
        self.assertTrue(self.one_on_disk("app.js", os.path.join(area, "two/build"), os.path.join(area, "three/deep")))
        self.assertEqual(self.seen(area), before)
        self.assertEqual([os.lstat(os.path.join(area, name)).st_ino for name in alone], inodes)
        self.assertNotIn(physical_key(os.path.join(area, "kept/film.y4m")), films)

    def test_a_git_copy_among_the_work_folders_stays_as_it_was(self) -> None:
        first, second = self.add("first"), self.add("second")
        for copy in (first, second):
            write(os.path.join(copy, "ignored-by-nobody.bin"), "new\n" * 30000)
        self.old(self.main, first, second)
        before = self.seen(second)
        policy = replace(self.policy, share={"roots": [], "folders": [self.root]})
        with mock.patch("disk_os.share.time.time", return_value=time.time() + 7200):
            self.assertEqual(share.anywhere(policy, apply=True)["shared"], 5)  # two in all three copies, one in two
        for name in ("big.txt", "ignored-by-nobody.bin"):
            self.assertTrue(self.one_on_disk(name, first, second), name)
        self.assertEqual(self.seen(second), before)

    @unittest.skipUnless(sys.platform == "darwin", "on Linux the file itself stays, so Git has nothing to look at")
    def test_git_looks_at_the_copies_only_while_there_is_time(self) -> None:
        copies = [self.add(name) for name in ("first", "second", "third")]
        self.old(self.main, *copies)
        policy = replace(self.policy, share={"roots": [], "folders": [self.root]})
        late, real = [0.0], time.monotonic
        with mock.patch("disk_os.share.time.time", return_value=time.time() + 7200), \
                mock.patch("disk_os.share.time.monotonic", side_effect=lambda: real() + late[0]), \
                mock.patch("disk_os.share._know_again", side_effect=lambda copy: late.__setitem__(0, 400.0)) as look:
            self.assertGreater(share.anywhere(policy, apply=True)["shared"], 3)
        self.assertEqual(look.call_count, 1)

    @unittest.skipUnless(sys.platform == "darwin", "on Linux the file itself stays, whoever has it open")
    def test_a_work_file_from_just_now_or_open_is_left_alone(self) -> None:
        policy, area = self.work_folders()
        self.assertEqual(set(share.anywhere(policy, apply=True)["skipped"]), {"just-changed"})
        self.used = {os.path.join(cur, name) for cur, _dirs, files in os.walk(area) for name in files}
        with mock.patch("disk_os.share.time.time", return_value=time.time() + 7200):
            out = share.anywhere(policy, apply=True)
        self.assertEqual((out["shared"], out["skipped"]), (0, {"may-be-open": 4}))

    @unittest.skipUnless(sys.platform == "darwin", "a Mac gives a new file its folder's group")
    def test_a_file_keeps_its_group(self) -> None:
        policy, area = self.work_folders()
        other = next(gid for gid in os.getgroups() if gid != os.stat(area).st_gid)
        one, two = os.path.join(area, "two/build"), os.path.join(area, "three/deep/app.js")
        for path in (one, os.path.join(one, "app.js")):  # as in /private/tmp: the folder has this group and so do its files
            os.chown(path, -1, other)
        os.chown(two, -1, other)  # only the file has it, so no clone here can
        with mock.patch("disk_os.share.time.time", return_value=time.time() + 7200):
            share.anywhere(policy, apply=True)
            write(two + ".again.js", "code\n" * 30000)
            share.anywhere(policy, apply=True)
        self.assertEqual([os.stat(path).st_gid for path in (os.path.join(one, "app.js"), two)], [other, other])
        self.assertEqual(physical_key(os.path.join(one, "app.js")), physical_key(two + ".again.js"))

    def test_it_says_when_time_ran_out(self) -> None:
        policy, _area = self.work_folders()
        out = share.anywhere(policy, apply=True, budget_s=0.0)
        self.assertEqual((out["stopped"], out["shared"]), (True, 0))

    def test_the_guard_looks_through_the_work_folders_every_three_hours(self) -> None:
        policy, _area = self.work_folders()
        policy = replace(policy, finished_copies={})
        with mock.patch("disk_os.autopilot.reap_orphaned_headless_browsers", return_value={"detected_count": 0}), \
                mock.patch("disk_os.share.time.time", return_value=time.time() + 7200):
            runs = [run_guard(policy, self.store, floor_gib=0.0, apply=True, issues_path=os.path.join(self.tmp, "i.jsonl")) for _ in range(2)]
        self.assertEqual([run.get("share_anywhere", {}).get("shared") for run in runs], [3, None])

    def test_the_setting_is_checked(self) -> None:
        path = os.path.join(self.tmp, "policy.json")
        for bad in ({"roots": "one"}, {"roots": [], "min_kib": 0}, {"roots": [], "built": [".out/work"]}, {"roots": [], "folders": ["scratch"]}):
            write(path, json.dumps({"share": bad}))
            with self.assertRaises(ValueError):
                Policy.load(path)


if __name__ == "__main__":
    unittest.main()
