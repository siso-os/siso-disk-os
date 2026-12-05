"""Heartbeat must report what the scanner indexed, and say "unknown" when it cannot read it.

Regression for the 5 Dec 2026 fleet page that showed "max DB 0.0 GiB, 0 wt, All clear" while the
laptop held a 9.3 GiB statev2.sqlite and 252 worktrees: the heartbeat queried `sqlite_dbs` and
`worktrees.mtime_ns`, neither of which the scanner creates, and swallowed the error as zeros.
"""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from disk_os.fleet_plane import _next_action_for_hb, _read_latest_scan_metrics, render_fleet_html, validate_heartbeat
from disk_os.scanner import init_db

GIB = 1024**3


def _hb(**over: object) -> dict:
    hb = {
        "v": 1, "node": "n1", "role": "linux-workstation", "os": "linux", "fs": "btrfs",
        "ts": int(time.time()), "scan_age_s": 10, "ver": "2.4.0",
        "disk": {"total_gb": 367.1, "free_gb": 59.4, "free_struct_gb": 59.4, "floor_gb": 23.0},
        "mem": {"avail_pct": 35.0, "swap_gb": 0.0, "psi10": 1.0},
        "vm": {"sparse_gb": 0.0, "reclaim_est_gb": 0.0},
        "db": {"largest_gb": 9.35, "freelist_pct": 0},
        "wt": {"n": 252, "idle48": 3, "hib_gb": 0.0},
        "burn": {"gbpd_24h": 0.0, "gbpd_7d": 0.0, "days_to_floor": 999.0},
        "ap": {"last_ok_h": 1.0, "reclaimed_gb_24h": 0.0, "p1": 2},
    }
    for path, val in over.items():
        sec, key = path.split("__")
        hb[sec][key] = val
    return hb


class HeartbeatTruthTests(unittest.TestCase):
    def _index_with_rows(self, tmp: str) -> str:
        idx = os.path.join(tmp, "index.sqlite")
        conn = init_db(idx)  # the scanner's real schema, so a rename on either side fails here
        now = int(time.time())
        conn.execute(
            "INSERT INTO snapshots (ts, engine, device_bytes, allocated_bytes, unallocated_bytes, df_free_bytes, "
            "data_used_bytes, meta_phys_alloc_bytes, meta_phys_used_bytes, dynamic_reclaim) "
            "VALUES (?, 'btrfs', 0, 0, 0, 0, 0, 0, 0, 0)",
            (now,),
        )
        snap = conn.execute("SELECT MAX(id) FROM snapshots").fetchone()[0]
        old_ns = int((now - 72 * 3600) * 1e9)
        new_ns = int(now * 1e9)
        for i, mt in enumerate((old_ns, old_ns, new_ns)):
            path = f"/wt/lane{i}"
            conn.execute(
                "INSERT INTO worktrees VALUES (?, ?, 'main', 'abc', 0, 0, 0, 0, 0, 'L1.5', '')", (snap, path)
            )
            conn.execute(
                "INSERT INTO worktree_cache VALUES (?, ?, ?, ?, 'main', 'abc', 0, 0, 0, 0, 'L1.5', '', ?)",
                (path, mt, mt, mt, now),
            )
        conn.execute("INSERT INTO watched_dbs VALUES (?, '/db/big.sqlite', ?, ?, ?, 2)", (snap, 9 * GIB, GIB // 8, GIB))
        conn.execute("INSERT INTO watched_dbs VALUES (?, '/db/small.sqlite', ?, 0, 0, 2)", (snap, GIB // 10))
        conn.commit()
        conn.close()
        return idx

    def test_reads_scanner_schema_not_zeros(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m = _read_latest_scan_metrics(self._index_with_rows(tmp))
        self.assertEqual(m["wt_n"], 3)
        self.assertEqual(m["wt_idle48"], 2)
        self.assertAlmostEqual(m["largest_db_gb"], 9.12, delta=0.01)
        self.assertEqual(m["freelist_pct"], 11)

    def test_unreadable_index_is_unknown_not_healthy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            idx = os.path.join(tmp, "index.sqlite")
            conn = sqlite3.connect(idx)
            conn.execute("CREATE TABLE snapshots (id INTEGER PRIMARY KEY, ts INTEGER)")  # drifted schema
            conn.execute("INSERT INTO snapshots (ts) VALUES (?)", (int(time.time()),))
            conn.commit()
            conn.close()
            m = _read_latest_scan_metrics(idx)
        self.assertIsNone(m["wt_n"])
        self.assertIsNone(m["largest_db_gb"])
        hb = _hb(db__largest_gb=None, db__freelist_pct=None, wt__n=None, wt__idle48=None)
        self.assertTrue(validate_heartbeat(hb)[0])
        act, sev = _next_action_for_hb(hb)
        self.assertEqual(sev, "warn")
        self.assertNotIn("All clear", act)
        page = render_fleet_html({"ts": 0, "node_count": 1, "online_count": 1, "nodes": [{"node": "n1", "status": "ok", "heartbeat": hb}]})
        self.assertIn("unknown", page)

    def test_below_floor_outranks_big_db(self) -> None:
        act, sev = _next_action_for_hb(_hb(disk__free_gb=10.0))
        self.assertEqual(sev, "crit")
        self.assertIn("below floor", act)


if __name__ == "__main__":
    unittest.main()
