"""Every byte once, and every change in free space accounted for."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from disk_os import autopilot, cli, scanner, sight
from disk_os.fs_ops import run_lock
from disk_os.policy import Policy

MIB = 1024 * 1024
GIB = 1024 * MIB
MAC = unittest.skipUnless(sys.platform == "darwin", "macOS call")
LINUX = unittest.skipUnless(sys.platform == "linux", "a real Linux disk")


def write(path: str, size: int) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(os.urandom(size))
    return path


class Folder(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="disk-sight-")
        self.addCleanup(tmp.cleanup)
        self.top = os.path.realpath(tmp.name)
        # Without this a test that runs `guard --apply` uses this machine's own settings, and rings its real alarm.
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{self.top}/config", "SISO_DISK_POLICY": ""})
        env.start()
        self.addCleanup(env.stop)


@MAC
class Walk(Folder):
    def bytes_of(self, sizes: dict[str, list[int]]) -> int:
        return sum(row[0] for row in sizes.values())

    def test_a_clone_and_a_second_link_add_nothing(self) -> None:
        one = write(f"{self.top}/a/file", 4 * MIB)
        alone = self.bytes_of(sight.walk(self.top)[0])
        os.link(one, f"{self.top}/a/link")
        self.assertEqual(self.bytes_of(sight.walk(self.top)[0]), alone)
        if subprocess.run(["cp", "-c", one, f"{self.top}/clone"], capture_output=True).returncode:
            self.skipTest("this disk cannot clone")
        self.assertEqual(self.bytes_of(sight.walk(self.top)[0]), alone)
        self.assertGreaterEqual(alone, 4 * MIB)
        self.assertLess(alone, 5 * MIB)

    def test_a_walk_that_needs_too_much_memory_ends_with_an_error(self) -> None:
        """Wherever the memory grows: also in the one folder there is, after its last names were read."""
        for number in range(3000):  # more than one call returns
            open(f"{self.top}/{number:0100}", "wb").close()
        asked = []

        def used(_who: int) -> mock.Mock:
            asked.append(1)
            return mock.Mock(ru_maxrss=90 * MIB + (sight.MEMORY + 1 if len(asked) > allowed else 0))

        allowed = 1000
        with mock.patch.object(sight.resource, "getrusage", side_effect=used):
            sight.walk(self.top)
            most = len(asked)
            self.assertGreater(most, 3)
            for allowed in range(1, most):
                asked.clear()
                with self.assertRaisesRegex(OSError, "256 MiB of memory"):
                    sight.walk(self.top)

    def test_a_walk_stops_when_free_space_falls_under_a_line_that_held(self) -> None:
        for number in range(3):
            write(f"{self.top}/{number}/file", 1)
        lines = (30 * GIB, 25 * GIB)
        for free, stops_at in (([35, 35, 29], "30 GiB"), ([28, 28, 24], "25 GiB"), ([20, 20, 9], None), ([35, 34, 31], None)):
            left = [amount * GIB for amount in free]
            with self.subTest(free), mock.patch.object(sight, "LOOK_EVERY_S", 0.0), \
                 mock.patch.object(sight, "_free", side_effect=lambda _: left.pop(0) if len(left) > 1 else left[0]):
                if stops_at:
                    with self.assertRaisesRegex(sight.SpaceFell, stops_at):
                        sight.walk(self.top, lines=lines)
                else:
                    self.assertEqual(len(sight.walk(self.top, lines=lines)[0]), 4)

    def test_a_disk_image_counts_what_it_holds_not_what_it_promises(self) -> None:
        with open(f"{self.top}/disk", "wb") as fh:
            fh.write(os.urandom(MIB))
            fh.truncate(50 * GIB)
        self.assertLess(self.bytes_of(sight.walk(self.top)[0]), 2 * MIB)

    def test_the_last_write_and_the_last_read_come_with_the_size(self) -> None:
        os.utime(write(f"{self.top}/a/old", 10), (2000, 1000))
        os.utime(write(f"{self.top}/a/older", 10), (500, 400))
        self.assertEqual(sight.walk(self.top)[0][f"{self.top}/a"][2:], [1000, 2000])

    def test_deep_folders_count_in_the_last_one_with_an_entry(self) -> None:
        write(f"{self.top}/a/b/c/d/file", MIB)
        write(f"{self.top}/a/file", 2 * MIB)
        sizes, unread = sight.walk(self.top, depth=2)
        self.assertEqual({path[len(self.top):]: row[:2] for path, row in sizes.items()},
                         {"": [0, 0], "/a": [2 * MIB, 1], "/a/b": [MIB, 1]})
        self.assertEqual(unread, [])
        named, _ = sight.walk(self.top, named=[f"{self.top}/a/b/c/d"], depth=2)
        self.assertEqual(named[f"{self.top}/a/b/c/d"][:2], [MIB, 1])
        self.assertEqual(named[f"{self.top}/a/b"][:2], [0, 0])

    def test_a_folder_that_never_opens_is_named_and_passed_by(self) -> None:
        write(f"{self.top}/ok/file", MIB)
        for name in ("hangs", "hangs-too"):
            os.mkdir(f"{self.top}/{name}")
        real = os.open

        def slow(path: str, *args: int) -> int:
            if "/hangs" in str(path):
                time.sleep(60)
            return real(path, *args)

        began = time.monotonic()
        with mock.patch.object(sight, "STUCK_S", 0.1), mock.patch.object(sight, "STUCK_AGAIN_S", 0.05), \
                mock.patch("disk_os.sight.os.open", slow), \
                mock.patch.object(sight.signal, "setitimer", side_effect=sight.signal.setitimer) as timer:
            sizes, unread = sight.walk(self.top)
        self.assertLess(time.monotonic() - began, 40)
        self.assertEqual(sorted(unread), [f"{self.top}/hangs", f"{self.top}/hangs-too"])
        self.assertEqual([call.args[1] for call in timer.call_args_list], [0.1, 0.05, 0.05, 0], "less for the next one")
        self.assertEqual(sizes[f"{self.top}/ok"][:2], [MIB, 1])

    def test_a_skipped_folder_is_never_opened(self) -> None:
        os.mkdir(f"{self.top}/private")
        opened = []
        real = os.open
        with mock.patch("disk_os.sight.os.open", lambda path, *args: opened.append(path) or real(path, *args)):
            _, unread = sight.walk(self.top, skip=[f"{self.top}/private"])
        self.assertEqual((opened, unread), ([self.top], [f"{self.top}/private"]))


class Sums(unittest.TestCase):
    def test_small_folders_add_up_in_the_one_above(self) -> None:
        sizes = {"/": [1, 1, 5, 9], "/a": [2, 1, 6, 0], "/a/b": [100, 1, 8, 0], "/a/c": [3, 1, 0, 0],
                 "/a/c/d": [4, 1, 7, 4], "/z": [90, 2, 0, 10]}
        self.assertEqual(sight.fold(sizes, least=50),
                         {"/": [10, 4, 7, 9], "/a/b": [100, 1, 8, 0], "/z": [90, 2, 0, 10]})
        self.assertEqual(sight.whole(sizes)["/"], [200, 7, 8, 10])
        self.assertEqual(sight.whole(sizes)["/a"], [109, 4, 8, 4])
        self.assertEqual(sizes["/a"], [2, 1, 6, 0])

    def test_an_answer_that_does_not_come_counts_as_no(self) -> None:
        late = subprocess.TimeoutExpired("head", 5)
        with mock.patch.object(sight.subprocess, "run", side_effect=late):
            self.assertFalse(sight.reads_everything())

    def test_every_change_in_free_space_is_accounted_for(self) -> None:
        old = [("folder", "/a", 10), ("folder", "/gone", 5), ("volume", "swap", 1), ("unseen", "", 7), ("free", "", 77)]
        new = [("folder", "/a", 13), ("folder", "/new", 20), ("volume", "swap", 4), ("open", "/x", 2),
               ("unseen", "", 6), ("free", "", 55)]
        out = sight.explain(old, new)
        self.assertEqual([(row["path"], row["delta_bytes"]) for row in out["deltas"]],
                         [("/new", 20), ("/gone", -5), ("/a", 3), ("swap", 3), ("/x", 2)])
        self.assertEqual((out["explained_bytes"], out["unexplained_bytes"], out["df_free_delta_bytes"]), (23, -1, -22))
        self.assertEqual(out["explained_bytes"] + out["unexplained_bytes"] + out["df_free_delta_bytes"], 0)

    def test_a_folder_only_one_survey_could_read_is_not_growth(self) -> None:
        old = [("unread", "/h/private", 0), ("unseen", "", 50), ("free", "", 50)]
        new = [("folder", "/h/private/x", 40), ("unseen", "", 10), ("free", "", 50)]
        out = sight.explain(old, new)
        self.assertEqual((out["deltas"], out["unexplained_bytes"]), ([], 0))


class Survey(Folder):
    def survey(self, sizes: dict[str, list[int]], unread: list[str], full: bool = True) -> tuple[dict, mock.Mock]:
        readings = [(100 * GIB, {"Data": 60 * GIB, "VM": 2 * GIB}), (98 * GIB, {"Data": 62 * GIB, "VM": 2 * GIB})]
        walk = mock.Mock(return_value=(sizes, unread))
        with mock.patch.object(sight, "DATA", self.top), mock.patch.object(sight.sys, "platform", "darwin"), \
             mock.patch.object(sight, "volumes", side_effect=readings), mock.patch.object(sight, "walk", walk), \
             mock.patch.object(sight, "deleted_but_open", return_value=[("/x (deleted)", GIB)]), \
             mock.patch.object(sight, "reads_everything", return_value=full):
            return sight.survey(), walk

    def test_the_rows_add_up_to_the_container(self) -> None:
        out, _ = self.survey({self.top: [0, 0, 0, 0], f"{self.top}/a": [40 * GIB, 9, 0, 0]}, [])
        rows = {(kind, path): size for kind, path, size, *_ in out["rows"]}
        self.assertEqual(rows[("volume", "swap")], 2 * GIB)
        self.assertEqual(rows[("free", "")], 99 * GIB)
        self.assertEqual(rows[("folder", "/a")], 40 * GIB)
        self.assertEqual(rows[("unseen", "")], 20 * GIB)
        self.assertEqual(sum(rows.values()), (99 + 61 + 2) * GIB)

    def test_without_full_access_it_asks_nobody(self) -> None:
        home = os.path.realpath(os.path.expanduser("~"))
        _, walk = self.survey({self.top: [0, 0, 0, 0]}, [], full=False)
        self.assertIn(f"{self.top}{home}/Downloads", walk.call_args.kwargs["skip"])
        _, walk = self.survey({self.top: [0, 0, 0, 0]}, [])
        self.assertEqual(list(walk.call_args.kwargs["skip"]), [])

    def test_only_the_homes_unread_folders_are_kept(self) -> None:
        home = os.path.realpath(os.path.expanduser("~"))
        out, _ = self.survey({self.top: [0, 0, 0, 0]}, [f"{self.top}{home}/Downloads", f"{self.top}/private/var/db/x"])
        self.assertEqual([row[1] for row in out["rows"] if row[0] == "unread"], [f"{home}/Downloads"])

    def test_a_system_it_does_not_know_gives_nothing(self) -> None:
        with mock.patch.object(sight.sys, "platform", "freebsd"):
            self.assertIsNone(sight.survey())


class PlainWalk(Folder):
    """The walk that Linux takes. It works on every system, so its sizes are tested on every system."""

    def test_it_measures_what_the_macs_own_call_measures(self) -> None:
        one = write(f"{self.top}/a/b/c/d/file", 2 * MIB)
        os.link(one, f"{self.top}/a/link")
        write(f"{self.top}/a/file", MIB)
        os.symlink("/", f"{self.top}/a/everything")
        os.utime(f"{self.top}/a/file", (4000, 3000))
        os.utime(one, (2000, 1000))
        sizes, unread = sight.walk_plainly(self.top, depth=2)
        link = os.lstat(f"{self.top}/a/everything").st_blocks * 512  # Btrfs gives a symlink a block of its own, others none
        self.assertEqual(sum(row[0] for row in sizes.values()), 3 * MIB + link)
        self.assertEqual((sorted(path[len(self.top):] for path in sizes), unread), (["", "/a", "/a/b"], []))
        named, _ = sight.walk_plainly(self.top, named=[f"{self.top}/a/b/c/d"], depth=2)
        self.assertEqual(named[f"{self.top}/a/b/c/d"][1:], [1, 1000, 2000])
        if sys.platform == "darwin":
            self.assertEqual(sight.whole(sizes)[self.top][0], sight.whole(sight.walk(self.top)[0])[self.top][0])

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_what_it_may_not_read_is_named_and_what_went_away_hides_nothing(self) -> None:
        write(f"{self.top}/a/file", MIB)
        os.mkdir(f"{self.top}/locked", 0)
        self.addCleanup(os.chmod, f"{self.top}/locked", 0o700)
        real = os.scandir

        class Gone:
            path, name = f"{self.top}/a/gone", "gone"
            is_dir = staticmethod(lambda **_: False)
            stat = mock.Mock(side_effect=FileNotFoundError)

        @contextlib.contextmanager
        def names(path: str):
            with real(path) as found:
                yield [Gone, *found]

        with mock.patch.object(sight.os, "scandir", names):
            sizes, unread = sight.walk_plainly(self.top)
        self.assertEqual((sizes[f"{self.top}/a"][:2], unread), ([MIB, 1], [f"{self.top}/locked"]))

    def test_it_ends_when_space_falls_or_it_needs_too_much_memory(self) -> None:
        write(f"{self.top}/a/file", 1)
        left = [35 * GIB, 35 * GIB, 29 * GIB]
        with mock.patch.object(sight, "LOOK_EVERY_S", 0.0), mock.patch.object(sight, "_free", side_effect=lambda _: left.pop(0)), \
                self.assertRaisesRegex(sight.SpaceFell, "30 GiB"):
            sight.walk_plainly(self.top, lines=[30 * GIB])
        with mock.patch.object(sight, "_memory", side_effect=[0, sight.MEMORY + 1]), self.assertRaisesRegex(OSError, "256 MiB of memory"):
            sight.walk_plainly(self.top)

    def test_the_rows_add_up_to_the_disk(self) -> None:
        write(f"{self.top}/a/file", MIB)
        with mock.patch.object(sight.sys, "platform", "linux"), mock.patch.dict(os.environ, HOME=self.top, XDG_CACHE_HOME=""), \
                mock.patch.object(sight, "LEAST", 1):
            out = sight.survey()
        disk = os.statvfs(self.top)
        held = sum(row[2] for row in out["rows"] if row[0] != "free")
        self.assertAlmostEqual(held, (disk.f_blocks - disk.f_bfree) * disk.f_frsize, delta=GIB)  # others write meanwhile
        self.assertEqual([row[0] for row in out["rows"][-2:]], ["unseen", "free"])
        self.assertEqual(out["whole"][self.top][:2], [MIB, 1])


class Snapshots(Folder):
    def setUp(self) -> None:
        super().setUp()
        self.db, self.issues = f"{self.top}/state/index.sqlite", f"{self.top}/issues.jsonl"
        os.mkdir(f"{self.top}/caches")
        write(f"{self.top}/caches/big/file", MIB)
        self.policy = Policy(scan_roots=(f"{self.top}/caches",), cache_paths=(), worktree_roots=(), scratch_roots=(),
                             archive_roots=(), package_stores=(), sqlite_watches=())

    def scan(self, rows: list[tuple[str, str, int, int]], at: float) -> int:
        big = os.path.join(self.top, "caches", "big")
        found = {"rows": rows, "whole": {big: [7 * GIB, 3, 0, 0]}, "seconds": 1.0}
        with mock.patch.object(scanner, "survey", return_value=found), \
             mock.patch.object(scanner.time, "time", return_value=at):
            return scanner.run_scan(self.policy, db_path=self.db, fast=True, whole=True)["snapshot_id"]

    def refresh(self, **survey: object) -> dict:
        with mock.patch.object(scanner, "survey", **survey):
            return scanner.refresh_snapshot(self.policy, self.db, self.issues)

    def blame(self, *more: str) -> str:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["blame", "--since", "3h", "--db", self.db, *more]), 0)
        return out.getvalue()

    def test_blame_explains_the_change_and_says_what_it_cannot(self) -> None:
        now = time.time()
        self.scan([("folder", "/older", GIB, 1, 0, 0), ("unseen", "", 0, 0, 0, 0), ("free", "", 90 * GIB, 0, 0, 0)], now - 9 * 3600)
        first = self.scan([("folder", "/vm", 30 * GIB, 1, 0, 0), ("volume", "swap", GIB, 0, 0, 0), ("unseen", "", GIB, 0, 0, 0),
                           ("free", "", 32 * GIB, 0, 0, 0)], now - 4 * 3600)
        last = self.scan([("folder", "/vm", 40 * GIB, 1, 0, 0), ("volume", "swap", 4 * GIB, 0, 0, 0), ("folder", "/new", GIB, 5, 0, 0),
                          ("unseen", "", 2 * GIB, 0, 0, 0), ("free", "", 17 * GIB, 0, 0, 0)], now)
        data = json.loads(self.blame("--json", "--limit", "2"))["data"]
        self.assertEqual((data["from_snapshot"], data["to_snapshot"]), (first, last))
        self.assertEqual([(row["path"], row["delta_bytes"] // GIB) for row in data["deltas"]], [("/vm", 10), ("swap", 3)])
        self.assertEqual((data["other_changes"], data["other_delta_bytes"]), (1, GIB))
        self.assertEqual((data["unexplained_bytes"], data["df_free_delta_bytes"]), (GIB, -15 * GIB))
        text = self.blame()
        self.assertIn("not explained", text)
        self.assertIn("Free space went from 32.00 GiB to 17.00 GiB (-15.00 GiB)", text)

    def test_a_whole_survey_gives_regions_that_are_never_cut_short(self) -> None:
        one = self.scan([("free", "", 1, 0, 0, 0)], time.time())
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            rows = conn.execute("SELECT bytes, file_count, truncated FROM regions WHERE snapshot_id=?", (one,)).fetchall()
        self.assertEqual(rows, [(7 * GIB, 3, 0)])

    @MAC
    def test_a_scan_takes_what_the_real_walk_gives(self) -> None:
        """From the walk to the index with nothing in between made up: a disk whose data volume is one folder."""
        write(f"{self.top}/disk{self.top}/caches/big/file", 2 * MIB)
        with mock.patch.object(sight, "DATA", f"{self.top}/disk"), \
             mock.patch.object(sight, "volumes", return_value=(9 * GIB, {"Data": GIB})), \
             mock.patch.object(sight, "deleted_but_open", return_value=[]):
            one = scanner.run_scan(self.policy, db_path=self.db, fast=True, whole=True)["snapshot_id"]
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            regions = conn.execute("SELECT bytes, file_count, truncated FROM regions WHERE snapshot_id=?", (one,)).fetchall()
            total = conn.execute("SELECT sum(bytes), max(written) > 0 FROM usage WHERE snapshot_id=?", (one,)).fetchone()
        self.assertEqual(regions, [(2 * MIB, 1, 0)])
        self.assertEqual(total, (10 * GIB, 1))

    def test_one_survey_alone_leaves_blame_as_it_was(self) -> None:
        scanner.run_scan(self.policy, db_path=self.db, fast=True)
        self.scan([("free", "", 1, 0, 0, 0)], time.time())
        self.assertNotIn("whole_disk", json.loads(self.blame("--json"))["data"])

    def test_a_snapshot_is_taken_once_an_hour(self) -> None:
        good = {"rows": [("free", "", 1, 0, 0, 0)], "whole": {}, "seconds": 2.0}
        self.assertTrue(self.refresh(return_value=good)["taken"])
        self.assertFalse(self.refresh(side_effect=AssertionError("too soon"))["taken"])
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE snapshots SET ts = ts - 3601")
        self.assertTrue(self.refresh(return_value=good)["taken"])

    def test_only_one_process_surveys_the_disk_at_a_time(self) -> None:
        lock = f"{self.top}/state/survey.lock"

        def walk(*_args: object, **_more: object) -> dict:
            with self.assertRaises(BlockingIOError), run_lock(lock, wait=False):
                pass
            return {"rows": [("free", "", 1, 0, 0, 0)], "whole": {}, "seconds": 2.0}

        with run_lock(lock):
            other = self.refresh(side_effect=AssertionError("a second walk"))
        self.assertEqual((other["taken"], other["space_fell"]), (False, False))
        self.assertIn("another process is taking one now", other["error"])
        full = self.refresh(side_effect=BlockingIOError(35, "no more processes"))  # not to be taken for another survey
        self.assertIn("no more processes", full["error"])
        self.assertTrue(self.refresh(side_effect=walk)["taken"])

    def test_a_quick_scan_is_no_snapshot_of_the_whole_disk(self) -> None:
        scanner.run_scan(self.policy, db_path=self.db, fast=True)
        good = {"rows": [("free", "", 1, 0, 0, 0)], "whole": {}, "seconds": 2.0}
        self.assertTrue(self.refresh(return_value=good)["taken"])

    @LINUX
    def test_on_linux_the_alarm_can_name_who_holds_the_disk(self) -> None:
        write(f"{self.top}/caches/huge/file", 80 * MIB)
        with mock.patch.dict(os.environ, HOME=self.top):
            self.assertTrue(scanner.refresh_snapshot(self.policy, self.db, self.issues)["taken"])
            self.assertIn("~/caches/huge", autopilot.holders_in_words(self.db, self.policy, None))

    def test_three_hours_without_one_opens_an_issue_and_the_next_closes_it(self) -> None:
        def issues() -> list[str]:
            if not os.path.exists(self.issues):
                return []
            with open(self.issues) as fh:
                return [json.loads(line)["status"] for line in fh]

        self.scan([("free", "", 1, 0, 0, 0)], time.time() - 2 * 3600)
        broken = {"side_effect": OSError("no reading")}
        self.assertIn("no reading", self.refresh(**broken)["error"])
        self.assertEqual(issues(), [])
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE snapshots SET ts = ts - 3601")
        self.assertIn("issue", self.refresh(**broken))
        self.assertIn("issue", self.refresh(**broken))
        self.assertEqual(issues(), ["open"])
        self.refresh(return_value={"rows": [("free", "", 1, 0, 0, 0)], "whole": {}, "seconds": 2.0})
        self.assertEqual(issues(), ["solved"])
        with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE snapshots SET ts = ts - 3601")
        self.assertTrue(self.refresh(side_effect=sight.SpaceFell(28, "less"))["space_fell"])
        self.assertFalse(self.refresh(**broken)["space_fell"])

    def test_after_two_weeks_one_a_day_is_kept(self) -> None:
        day = 86400
        noon = (int(time.time()) // day - 20) * day + day // 2
        rows = [("free", "", 1, 0, 0, 0)]
        first, second = self.scan(rows, noon), self.scan(rows, noon + 3600)
        recent = [self.scan(rows, time.time() - 7200), self.scan(rows, time.time())]
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual([row[0] for row in conn.execute("SELECT id FROM snapshots ORDER BY id")], [second, *recent])
            self.assertEqual(conn.execute("SELECT count(*) FROM usage WHERE snapshot_id=?", (first,)).fetchone(), (0,))


class Guard(Folder):
    def setUp(self) -> None:
        super().setUp()
        here = mock.patch.object(cli, "SURVEY_APART", False)
        here.start()
        self.addCleanup(here.stop)

    def test_on_a_mac_cleaning_never_waits_for_the_survey(self) -> None:
        # 24 December: the guard surveyed for over half an hour on a busy disk. launchd started no other, and 3 GiB went meanwhile.
        args = ["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--json"]
        started, real = [], subprocess.Popen

        def start(command: list, *more: object, **how: object) -> object:  # a Mac's guard runs other commands too
            if "--survey" not in command:
                return real(command, *more, **how)
            started.append((command, how))
            return mock.Mock()

        with mock.patch.object(cli, "SURVEY_APART", True), mock.patch.object(cli.subprocess, "Popen", side_effect=start), \
             mock.patch.object(cli, "refresh_snapshot", return_value={"taken": True}) as took, \
             mock.patch.object(cli, "report_big_folders", return_value=[]) as told, mock.patch.object(cli, "sound_alarm", return_value=None), \
             mock.patch.object(cli, "run_guard", return_value={"free_bytes": 1, "floor_bytes": 1}) as cleaned, \
             mock.patch.object(cli, "external_scan", return_value=False), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(started, [], "a preview starts nothing")
            self.assertEqual(cli.main([*args, "--apply"]), 0)
            self.assertEqual((cleaned.call_count, took.called, len(started)), (2, False, 1))
            command, how = started[0]
            self.assertTrue(how["start_new_session"], "it outlives the guard")
            self.assertTrue(os.access(command[1], os.X_OK))
            self.assertEqual(cli.main(command[2:]), 0)
            self.assertEqual((cleaned.call_count, took.call_count, told.call_count, len(started)), (2, 1, 1, 1), "the survey only surveys")
            self.assertEqual(took.call_args.args[1], f"{self.top}/i.sqlite")

    def test_these_tests_do_not_use_the_settings_of_the_machine_they_run_on(self) -> None:
        self.assertEqual(Policy.load().policy_source, "builtin-default")

    def test_the_guard_takes_the_snapshot_and_a_preview_does_not(self) -> None:
        args = ["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--json"]
        for more, times in (([], 0), (["--apply"], 1)):
            with mock.patch.object(cli, "refresh_snapshot", return_value={"taken": False}) as took, \
                 mock.patch.object(cli, "run_guard", return_value={"free_bytes": 1, "floor_bytes": 1}), \
                 mock.patch.object(cli, "external_scan", return_value=False), contextlib.redirect_stdout(io.StringIO()):
                cli.main(args + more)
            self.assertEqual(took.call_count, times)

    def test_it_cleans_again_at_once_when_free_space_fell_during_the_snapshot(self) -> None:
        with open(f"{self.top}/policy.json", "w") as fh:
            json.dump({"alarm": {"below_gib": 25, "command": ["true"]}}, fh)
        args = ["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--json", "--apply",
                "--floor", "30", "--policy", f"{self.top}/policy.json"]
        for answers, times in (([True, False], 2), ([True] * 9, 3)):
            took = mock.Mock(side_effect=[{"taken": False, "space_fell": fell} for fell in answers])
            with mock.patch.object(cli, "refresh_snapshot", took), mock.patch.object(cli, "sound_alarm", return_value=None), \
                 mock.patch.object(cli, "run_guard", return_value={"free_bytes": 1, "floor_bytes": 1}) as cleaned, \
                 mock.patch.object(cli, "external_scan", return_value=False), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(args), 0)
            self.assertEqual((cleaned.call_count, took.call_count), (times, times))
            self.assertEqual(took.call_args.kwargs["lines"], tuple(gib * GIB for gib in (30, 25, 20, 15, 10, 5, 2, 1)))

    def test_on_a_short_disk_it_removes_every_finished_copy_before_it_surveys(self) -> None:
        args = ["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--json", "--floor", "30"]

        def rounds(*finished: tuple, short: bool = True, apply: bool = True) -> tuple[int, int, list]:
            answers = [{"free_bytes": 1, "floor_bytes": 1, "below_floor": short,
                        "finished": {"enabled": True, "apply": apply, "kept": {}, "removed": [{"path": p} for p in gone],
                                     "stopped": stopped}} for gone, stopped in finished]
            out = io.StringIO()
            with mock.patch.object(cli, "refresh_snapshot", return_value={"taken": False}) as took, \
                 mock.patch.object(cli, "sound_alarm", return_value=None) as rang, \
                 mock.patch.object(cli, "run_guard", side_effect=answers) as cleaned, \
                 mock.patch.object(cli, "external_scan", return_value=False), contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(args + ["--apply"] * apply), 0)
            self.assertEqual(rang.call_count, cleaned.call_count * apply, "the alarm is looked at after every round")
            return cleaned.call_count, took.call_count, [row["path"] for row in json.loads(out.getvalue())["data"]["finished"]["removed"]]

        more, end = (["a", "b"], True), (["c"], False)
        self.assertEqual(rounds(more, end), (2, 1, ["a", "b", "c"]))
        self.assertEqual(rounds(more, ([], True)), (2, 1, ["a", "b"]), "a round that removes nothing ends it")
        self.assertEqual(rounds(more, short=False), (1, 1, ["a", "b"]))
        self.assertEqual(rounds(more, apply=False), (1, 0, ["a", "b"]))

    def test_the_log_tells_what_every_round_did_not_only_the_last(self) -> None:
        room = {"free_bytes": 1, "floor_bytes": 1, "below_floor": True}
        swept = {"enabled": True, "apply": True, "kept": {"used-lately": 4}, "removed": [
            {"path": "/copies/gone", "branch": "b", "idle_hours": 3, "op_id": "op_1"}]}
        big = {"mode": "apply", "net_free_bytes": 5, **dict.fromkeys((
            "total_reclaimed_bytes", "df_free_before_bytes", "df_free_after_bytes", "git_garbage_reclaimed_bytes", "dedupe_bytes"), 6)}
        answers = [{**room, "action": "escalated-autopilot", "finished": swept, "autopilot": big},
                   {**room, "action": "cooldown", "cleared_tmp": {"reaped_count": 7, "reaped_bytes": 2048, "held_count": 3}},
                   {**room, "action": "cooldown"}]
        out = io.StringIO()
        with mock.patch.object(cli, "refresh_snapshot", side_effect=[{"taken": False, "space_fell": True}] * 2 + [{"taken": False}]), \
             mock.patch.object(cli, "sound_alarm", return_value=None), mock.patch.object(cli, "run_guard", side_effect=answers), \
             mock.patch.object(cli, "external_scan", return_value=False), contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["guard", "--db", f"{self.top}/i.sqlite", "--state-db", f"{self.top}/s.sqlite", "--apply"]), 0)
        for words in ("action=escalated-autopilot", "FINISHED COPIES: removed 1. Staying: 4 used-lately.", "siso-disk undo op_1", "net-free=5 B",
                      "TEMPORARY FOLDERS: removed 7 (2.00 KiB). Staying: 3."):
            self.assertIn(words, out.getvalue())


if __name__ == "__main__":
    unittest.main()
