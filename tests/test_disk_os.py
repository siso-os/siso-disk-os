"""Unit and fixture tests for SISO Disk OS Phase 1 read-only core."""
from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest

from disk_os.btrfs import BtrfsEngine
from disk_os.cli import main
from disk_os.policy import Policy
from disk_os.scanner import inspect_sqlite_db, inspect_worktree, run_scan


def _git(cwd: str, *args: str) -> None:
    subprocess.run(["git", "-C", cwd, *args], check=True, capture_output=True, text=True)


class DiskOsTests(unittest.TestCase):
    def test_policy_l0_wins_and_unknown_defaults_l4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol_path = os.path.join(tmp, "policy.json")
            sacred = os.path.join(tmp, "work", "sacred-sub")
            cache = os.path.join(tmp, "work")
            with open(pol_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "sacred_paths": [sacred],
                        "cache_paths": [cache],
                        "scratch_roots": [os.path.join(tmp, "scratch")],
                    },
                    fh,
                )
            pol = Policy.load(pol_path)
            self.assertEqual(pol.classify(sacred)[0], "L0")
            self.assertEqual(pol.classify(os.path.join(sacred, "nested"))[0], "L0")
            self.assertEqual(pol.classify(os.path.join(cache, "ok"))[0], "L1")
            self.assertEqual(pol.classify(os.path.join(tmp, "scratch", "old"))[0], "L4")
            self.assertEqual(pol.classify(os.path.join(tmp, "unknown-dir"))[0], "L4")
            self.assertEqual(pol.classify(os.path.join(cache, ".ssh", "id"))[0], "L0")

    def test_btrfs_sysfs_sector_and_dup_math(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fs = os.path.join(tmp, "uuid-1")
            os.makedirs(os.path.join(fs, "devices", "dm-0"))
            os.makedirs(os.path.join(fs, "devices", "dm-1"))
            os.makedirs(os.path.join(fs, "allocation", "data", "single"))
            os.makedirs(os.path.join(fs, "allocation", "metadata", "dup"))
            os.makedirs(os.path.join(fs, "allocation", "system", "dup"))

            # 200 GiB total across two devices in 512-byte sectors.
            gib = 1024**3
            with open(os.path.join(fs, "devices", "dm-0", "size"), "w") as fh:
                fh.write(str((80 * gib) // 512))
            with open(os.path.join(fs, "devices", "dm-1", "size"), "w") as fh:
                fh.write(str((120 * gib) // 512))
            with open(os.path.join(fs, "allocation", "data", "total_bytes"), "w") as fh:
                fh.write(str(140 * gib))
            with open(os.path.join(fs, "allocation", "data", "bytes_used"), "w") as fh:
                fh.write(str(120 * gib))
            with open(os.path.join(fs, "allocation", "data", "dynamic_reclaim"), "w") as fh:
                fh.write("1")
            with open(os.path.join(fs, "allocation", "metadata", "total_bytes"), "w") as fh:
                fh.write(str(20 * gib))  # 2x DUP = 40 GiB physical
            with open(os.path.join(fs, "allocation", "metadata", "bytes_used"), "w") as fh:
                fh.write(str(12 * gib))  # 2x DUP = 24 GiB physical
            with open(os.path.join(fs, "allocation", "system", "total_bytes"), "w") as fh:
                fh.write(str(0))

            health = BtrfsEngine(sysfs_root=tmp).fs_health("/")
            self.assertEqual(health.engine, "btrfs")
            self.assertEqual(health.device_bytes, 200 * gib)
            self.assertEqual(health.meta_phys_alloc_bytes, 40 * gib)
            self.assertEqual(health.meta_slack_bytes, 16 * gib)
            self.assertEqual(health.unallocated_bytes, 20 * gib)
            self.assertEqual(health.dynamic_reclaim, 1)

    def test_worktree_ignored_env_and_tracked_hibernation_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "lane-a")
            os.makedirs(repo)
            _git(repo, "init", "-q")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "user.name", "Tester")
            with open(os.path.join(repo, ".gitignore"), "w") as fh:
                fh.write(".env\nnode_modules/\nbuild_out/\n")
            # Create a tracked fixture inside dist/ (must NOT be counted as hibernatable!).
            os.makedirs(os.path.join(repo, "dist"))
            with open(os.path.join(repo, "dist", "tracked.js"), "wb") as fh:
                fh.write(b"x" * 4096)
            _git(repo, "add", ".gitignore", "dist/tracked.js")
            _git(repo, "commit", "-q", "-m", "init")

            # Ignored secret + ignored regenerable node_modules.
            with open(os.path.join(repo, ".env"), "w") as fh:
                fh.write("API_KEY=synthetic\n")
            os.makedirs(os.path.join(repo, "node_modules", "pkg"))
            with open(os.path.join(repo, "node_modules", "pkg", "index.js"), "wb") as fh:
                fh.write(b"y" * 8192)

            pol = Policy(worktree_roots=(tmp,))
            rep = inspect_worktree(repo, pol, live_paths=set(), estimate_hib=True)
            self.assertIsNotNone(rep)
            assert rep is not None
            # Ignored .env MUST hold the lane at L4.
            self.assertEqual(rep.level, "L4")
            self.assertEqual(rep.ignored_secret_count, 1)
            # Only untracked node_modules (8192 B) counts as hibernatable, NOT tracked dist/ (4096 B).
            self.assertEqual(rep.hibernatable_bytes, 8192)
            # Strictly read-only: .env and node_modules untouched.
            self.assertTrue(os.path.exists(os.path.join(repo, ".env")))
            self.assertTrue(os.path.exists(os.path.join(repo, "node_modules", "pkg", "index.js")))

    def test_scan_blame_doctor_plan_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "root")
            cache_dir = os.path.join(root, "cache-a")
            os.makedirs(cache_dir)
            with open(os.path.join(cache_dir, "a.bin"), "wb") as fh:
                fh.write(b"0" * 1024)

            watched_db = os.path.join(tmp, "app.sqlite")
            conn = sqlite3.connect(watched_db)
            conn.execute("CREATE TABLE t (x TEXT)")
            conn.execute("INSERT INTO t VALUES ('hello')")
            conn.commit()
            conn.close()
            self.assertIsNotNone(inspect_sqlite_db(watched_db))

            pol_path = os.path.join(tmp, "policy.json")
            with open(pol_path, "w") as fh:
                json.dump(
                    {
                        "scan_roots": [root],
                        "cache_paths": [cache_dir],
                        "sqlite_watches": [watched_db],
                    },
                    fh,
                )
            idx_db = os.path.join(tmp, "index.sqlite")
            pol = Policy.load(pol_path)
            s1 = run_scan(pol, db_path=idx_db, scan_worktrees=False)
            self.assertEqual(s1["snapshot_id"], 1)

            # Grow cache_dir and take a second snapshot so blame detects exact +4096 delta.
            with open(os.path.join(cache_dir, "b.bin"), "wb") as fh:
                fh.write(b"1" * 4096)
            s2 = run_scan(pol, db_path=idx_db, scan_worktrees=False)
            self.assertEqual(s2["snapshot_id"], 2)

            # Doctor measures the runner's actual free space, even with a fixture index.
            with redirect_stdout(StringIO()) as out:
                rc = main(["--policy", pol_path, "--db", idx_db, "--json", "doctor"])
            findings = json.loads(out.getvalue())["data"]["findings"]
            self.assertEqual(rc, int(any(f["severity"] == "CRIT" for f in findings)))
            for subcmd in (["top"], ["blame", "--since", "1h"], ["dirty"], ["plan"]):
                rc = main(["--policy", pol_path, "--db", idx_db, "--json", *subcmd])
                self.assertEqual(rc, 0)

    def test_blame_skips_truncated_regions(self) -> None:
        from disk_os.cli import _cmd_blame
        from disk_os.scanner import init_db

        with tempfile.TemporaryDirectory() as tmp:
            idx_db = os.path.join(tmp, "index.sqlite")
            conn = init_db(idx_db)
            with conn:
                conn.execute(
                    "INSERT INTO snapshots (ts, engine, device_bytes, allocated_bytes, unallocated_bytes, "
                    "df_free_bytes, data_used_bytes, meta_phys_alloc_bytes, meta_phys_used_bytes, dynamic_reclaim) "
                    "VALUES (1000, 'posix', 100, 50, 50, 50, 50, 0, 0, NULL)"
                )
                conn.execute(
                    "INSERT INTO snapshots (ts, engine, device_bytes, allocated_bytes, unallocated_bytes, "
                    "df_free_bytes, data_used_bytes, meta_phys_alloc_bytes, meta_phys_used_bytes, dynamic_reclaim) "
                    "VALUES (2000, 'posix', 100, 60, 40, 40, 60, 0, 0, NULL)"
                )
                # Region A was truncated in snapshot 1 -> MUST NOT emit phantom delta.
                conn.execute("INSERT INTO regions VALUES (1, '/a', 100, 1, 'L4', 'test', 1)")
                conn.execute("INSERT INTO regions VALUES (2, '/a', 5000, 50, 'L4', 'test', 0)")
                # Region B was complete in both -> emits exact +2000 delta.
                conn.execute("INSERT INTO regions VALUES (1, '/b', 1000, 10, 'L1', 'test', 0)")
                conn.execute("INSERT INTO regions VALUES (2, '/b', 3000, 30, 'L1', 'test', 0)")
            conn.close()

            data, _hints = _cmd_blame(idx_db, "1h", 10)
            self.assertEqual(data["skipped_truncated"], 1)
            self.assertEqual(len(data["deltas"]), 1)
            self.assertEqual(data["deltas"][0]["path"], "/b")
            self.assertEqual(data["deltas"][0]["delta_bytes"], 2000)


if __name__ == "__main__":
    unittest.main()
