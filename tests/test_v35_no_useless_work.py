"""An emergency clean-up runs when it can free something. When it cannot, the issue says who holds the disk."""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from disk_os import autopilot, tmpwatch
from disk_os.holders import holders, in_words, nothing_to_free
from disk_os.leases import LeaseStore
from disk_os.policy import Policy
from disk_os.scanner import init_db

GIB = 1024**3
HOUR = 3600


class Case(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="disk-useless-")
        self.addCleanup(tmp.cleanup)
        self.top = os.path.realpath(tmp.name)
        self.home, self.db = f"{self.top}/home", f"{self.top}/index.sqlite"
        self.issues, self.runs = f"{self.top}/issues.jsonl", f"{self.top}/runs.jsonl"
        env = mock.patch.dict(os.environ, {"HOME": self.home})
        env.start()
        self.addCleanup(env.stop)
        self.now = time.time()
        self.policy = Policy(policy_source="test", scan_roots=(), sacred_paths=(), cache_paths=(f"{self.home}/cache",),
                             worktree_roots=(f"{self.home}/lanes",),
                             owners=((f"{self.home}/vm", "The VM's keeper"), (f"{self.home}/vm/hot", "The cache's keeper")))
        self.store = LeaseStore(f"{self.top}/state.sqlite", f"{self.top}/ledgers")

    def survey(self, hours_ago: float, written: dict[str, float] = {}, **sizes: float) -> None:
        """Folders in the home, `__` for a slash, in GiB, and how many hours ago each was last written."""
        rows = [("folder", f"{self.home}/{name.replace('__', '/')}", int(size * GIB), 1,
                 int(self.now - written.get(name, 900) * HOUR), 0) for name, size in sizes.items()]
        with contextlib.closing(init_db(self.db)) as conn, conn:
            one = conn.execute("INSERT INTO snapshots (ts, engine, device_bytes, allocated_bytes, unallocated_bytes, "
                               "df_free_bytes, data_used_bytes, meta_phys_alloc_bytes, meta_phys_used_bytes) "
                               "VALUES (?, 'apfs', 0, 0, 0, 0, 0, 0, 0)", (int(self.now - hours_ago * HOUR),)).lastrowid
            conn.executemany("INSERT INTO usage VALUES (?, ?, ?, ?, ?, ?, ?)", [(one, *row) for row in rows]
                             + [(one, "unseen", "", 0, 0, 0, 0), (one, "free", "", 12 * GIB, 0, 0, 0)])

    def last_run(self, hours_ago: float = 4, freed: int = 3 << 20, **more: object) -> list[dict]:
        run = {"ts": int(self.now - hours_ago * HOUR), "mode": "apply", "escalated": True, "elapsed_ms": 1_440_000,
               "total_reclaimed_bytes": freed, **more}
        with open(self.runs, "w") as fh:
            fh.write(json.dumps(run) + "\n" + json.dumps({**run, "ts": int(self.now), "escalated": False}) + "\n")
        return [run]


class Skip(Case):
    def why(self, runs: list[dict], short: bool = True) -> str | None:
        return nothing_to_free(self.db, self.policy, runs, 4, 12, short, self.now)

    def test_nothing_new_is_old_enough(self) -> None:
        self.survey(30, lanes__a=2, cache=1)
        self.survey(11.5, lanes__a=2.2, cache=1)
        self.survey(1, {"lanes__new": 1}, lanes__a=2.2, lanes__new=9, cache=1, other=50)
        self.assertIn("took 24 min and freed 3 MiB. Only 205 MiB more", self.why(self.last_run()))

    def test_lanes_and_caches_that_became_old_enough_are_worth_a_run(self) -> None:
        self.survey(30, lanes__a=2, cache=1)
        self.survey(11.5, lanes__a=3.5, cache=1)
        self.assertIsNone(self.why(self.last_run()))
        self.survey(3.5, lanes__a=2, cache=2.5)
        self.assertIsNone(self.why(self.last_run()))

    def test_a_folder_that_went_quiet_counts_without_growing(self) -> None:
        for hours, runs_it in ((7, True), (2, False), (12, False)):
            self.survey(30, lanes__a=2, cache__one=2)
            self.survey(1, {"cache__one": hours}, lanes__a=2, cache__one=2)
            self.assertEqual(self.why(self.last_run()) is None, runs_it, hours)
        self.survey(0.5, {"lanes__a": 14}, lanes__a=2, cache__one=2)
        self.assertIsNone(self.why(self.last_run()))

    def test_what_went_quiet_during_the_last_run_counts(self) -> None:
        self.survey(30, cache__one=2)
        self.survey(1, {"cache__one": 8.2}, cache__one=2)
        self.assertIsNone(self.why(self.last_run()))
        self.assertIsNotNone(self.why(self.last_run(elapsed_ms=0)))

    def test_a_missing_fact_means_run_it(self) -> None:
        self.assertIsNone(self.why(self.last_run()))
        self.survey(10, lanes__a=2)
        self.assertIsNone(self.why(self.last_run()))
        self.survey(30, lanes__a=2)
        self.assertIsNone(self.why(self.last_run()), "the newest survey is from before the time that counts")
        self.survey(1, lanes__a=2)
        self.assertIsNotNone(self.why(self.last_run()))
        self.assertIsNone(self.why([]))
        self.survey(0.5, lanes__a=2, lanes__small=0.1, else__where=9)
        self.assertIsNotNone(self.why(self.last_run()))
        for name, runs_it in (("else/where", False), ("lanes/small", True)):
            with contextlib.closing(sqlite3.connect(self.db)) as conn, conn:
                conn.execute("UPDATE usage SET written=0 WHERE path=?", (f"{self.home}/{name}",))
            self.assertEqual(self.why(self.last_run()) is None, runs_it, f"no date for {name}")

    def test_a_run_that_was_worth_it_or_is_half_a_day_old_is_repeated(self) -> None:
        self.survey(60, lanes__a=2)
        self.survey(1, lanes__a=2)
        self.assertIsNotNone(self.why(self.last_run()))
        self.assertIsNone(self.why(self.last_run(freed=GIB)))
        self.assertIsNone(self.why(self.last_run(hours_ago=12)))
        self.assertIsNone(self.why(self.last_run(step_errors=["dedupe: disk full"])))
        daily = {"ts": int(self.now), "mode": "apply", "escalated": False, "total_reclaimed_bytes": GIB}
        self.assertIn("freed 3 MiB", self.why(self.last_run() + [daily]))

    def test_dedupe_put_off_for_memory_gets_its_turn(self) -> None:
        self.survey(60, lanes__a=2)
        self.survey(1, lanes__a=2)
        run = self.last_run(dedupe_deferred_for=["memory-pressure"])
        self.assertIsNotNone(self.why(run, short=True))
        self.assertIsNone(self.why(run, short=False))


class Holders(Case):
    def test_the_biggest_and_the_fastest_with_their_owners(self) -> None:
        self.survey(9, vm=1)
        self.survey(4, vm=30, vm__hot=2.9, lanes__a=1, big__x=3)
        self.survey(0, vm=36, vm__hot=2.9, lanes__a=1, lanes__b=2.5, big__x=3, big__y=2)
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            found = holders(conn, self.policy, self.store, top=3)
        self.assertEqual([(row["path"][len(self.home):], row["bytes"] // GIB, row["owner"]) for row in found["biggest"]],
                         [("/vm", 36, "The VM's keeper"), ("/big/x", 3, None), ("/vm/hot", 2, "The cache's keeper")])
        self.assertEqual([(row["path"][len(self.home):], row["bytes"] // GIB) for row in found["growing"]],
                         [("/vm", 6), ("/lanes/b", 2), ("/big/y", 2)])
        self.assertEqual(found["hours"], 4.0)
        self.assertIn("36.0 GiB ~/vm (The VM's keeper)", in_words(found))

    def test_a_lease_names_the_owner_of_what_is_in_it(self) -> None:
        os.makedirs(f"{self.home}/lanes/a/deps")
        self.store.acquire(f"{self.home}/lanes/a", "agent", "lane-keeper")
        self.survey(0, lanes__a__deps=5)
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(holders(conn, self.policy, self.store)["biggest"][0]["owner"], "lane-keeper")

    def test_the_policy_file_names_owners(self) -> None:
        with open(f"{self.top}/policy.json", "w") as fh:
            json.dump({"owners": {"~/vm": "Keeper"}}, fh)
        self.assertEqual(Policy.load(f"{self.top}/policy.json").owners, ((f"{self.home}/vm", "Keeper"),))


class Guard(Case):
    def guard(self, apply: bool = True, cycle: object = None) -> tuple[dict, mock.Mock]:
        run = mock.Mock(return_value=cycle)
        with mock.patch.object(autopilot, "run_autopilot", run), \
             mock.patch.object(autopilot, "reap_orphaned_headless_browsers", return_value={"detected_count": 0}), \
             mock.patch.object(autopilot, "collect_memory", return_value={}):
            out = autopilot.run_guard(self.policy, self.store, apply=apply, free_bytes=12 * GIB, issues_path=self.issues,
                                      runs_path=self.runs, index_db_path=self.db)
        return out, run

    def issue_rows(self) -> list[dict]:
        if not os.path.exists(self.issues):
            return []
        with open(self.issues) as fh:
            return [json.loads(line) for line in fh]

    def test_a_useless_run_is_skipped_and_the_issue_names_the_holders(self) -> None:
        self.last_run()
        self.survey(60, vm=30)
        self.survey(0, vm=36)
        out, run = self.guard(apply=False)
        self.assertEqual((out["action"], self.issue_rows()), ("nothing-to-free", []))
        for _ in range(2):
            out, run = self.guard()
        run.assert_not_called()
        [row] = self.issue_rows()
        self.assertEqual((row["id"], row["seen_count"], row["opened_by"]), (out["issue"], 2, "autopilot"))
        self.assertIn("36.0 GiB ~/vm (The VM's keeper)", row["detail"])
        self.assertIn("+6.0 GiB ~/vm", row["detail"])

    def test_a_run_that_leaves_the_disk_short_names_them_too(self) -> None:
        self.survey(0, vm=36)
        out, run = self.guard(cycle={"summary": {"df_free_after_bytes": 12 * GIB}})
        run.assert_called_once()
        self.assertEqual(out["action"], "escalated-autopilot")
        self.assertIn("36.0 GiB ~/vm (The VM's keeper)", self.issue_rows()[0]["detail"])

    def test_an_emergency_run_leaves_the_audit_to_the_daily_one(self) -> None:
        for escalated in (True, False):
            with mock.patch.object(autopilot, "optimize_audit", return_value={"findings": [], "finding_count": 0,
                                                                             "estimated_reclaim_bytes": 0}) as audit:
                autopilot.run_autopilot(self.policy, self.store, apply=False, escalated=escalated,
                                        issues_path=self.issues, runs_path=self.runs)
            self.assertEqual(audit.called, not escalated)


class Temp(Case):
    def entry(self, name: str, hours: float) -> str:
        path = f"{self.top}/tmp/{name}"
        os.makedirs(path)
        with open(f"{path}/out.txt", "w") as fh:
            fh.write(name)
        for one in (f"{path}/out.txt", path):
            os.utime(one, (self.now - hours * HOUR,) * 2)
        return path

    def sweep(self) -> dict:
        policy = Policy(policy_source="test", tmp_roots=(f"{self.top}/tmp",), tmp_rescue_house=f"{self.top}/house")
        with mock.patch.object(tmpwatch, "root_kind", return_value="persistent"), \
             mock.patch.object(tmpwatch, "discover_live_proc_paths", return_value=set()):
            return tmpwatch.sweep_tmp(policy, self.store, apply=True)

    def test_machine_made_names_go_after_three_idle_days_with_a_copy_kept(self) -> None:
        old, new = self.entry("suite-QBjHh7", 80), self.entry("suite-0ItUqV", 60)
        mine = [self.entry(name, 900) for name in ("notes-round2", "report-20261218", "platform-api", "README", "words-december")]
        out = self.sweep()
        self.assertEqual([os.path.exists(path) for path in (old, new, *mine)], [False] + [True] * 6)
        self.assertEqual((out["reaped_count"], out["rescued_count"]), (1, 1))

    def test_a_backlog_goes_over_several_runs(self) -> None:
        for name in ("a-QBjHh7", "b-0ItUqV", "c-dlu5rwtz"):
            self.entry(name, 80)
        with mock.patch.object(tmpwatch, "TEMP_PER_RUN", 2):
            self.assertEqual([self.sweep()["reaped_count"] for _ in range(3)], [2, 1, 0])

    def test_entries_the_name_settles_never_reach_the_lease_store(self) -> None:
        self.entry("notes", 900)
        self.entry("suite-0ItUqV", 60)
        with mock.patch.object(self.store, "active_owners_for_path", side_effect=AssertionError("asked")):
            out = self.sweep()
        self.assertEqual(out["held_reasons"], {"unknown-class": 1, "age-gate": 1})


if __name__ == "__main__":
    unittest.main()
