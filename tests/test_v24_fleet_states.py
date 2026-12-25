"""FLEET-100X R1: the page says STALE, learning, old version and not enrolled instead of a green guess."""
from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from disk_os.cli import _print_human
from disk_os.fleet_plane import (
    VERSION,
    _next_action_for_hb,
    collect_fleet,
    compute_burn_metrics,
    render_fleet_html,
    validate_heartbeat,
)
from disk_os.policy import Policy


def _hb(**over: object) -> dict:
    hb = {
        "v": 1, "node": "n1", "role": "linux-workstation", "os": "linux", "fs": "btrfs",
        "ts": int(time.time()), "scan_age_s": 600, "ver": VERSION,
        "disk": {"total_gb": 367.1, "free_gb": 59.4, "free_struct_gb": 59.4, "floor_gb": 23.0},
        "mem": {"avail_pct": 35.0, "swap_gb": 0.0, "psi10": 1.0},
        "vm": {"sparse_gb": 0.0, "reclaim_est_gb": 0.0},
        "db": {"largest_gb": 1.0, "freelist_pct": 0},
        "wt": {"n": 10, "idle48": 0, "hib_gb": 0.0},
        "burn": {"gbpd_24h": 0.0, "gbpd_7d": 0.0, "days_to_floor": 999.0},
        "ap": {"last_ok_h": 1.0, "reclaimed_gb_24h": 0.0, "p1": 0},
    }
    for path, val in over.items():
        if "__" in path:
            sec, key = path.split("__")
            hb[sec][key] = val
        else:
            hb[path] = val
    return hb


def _page(*hbs: dict, extra: list | None = None) -> str:
    nodes = [{"node": h["node"], "status": "ok", "heartbeat": h} for h in hbs] + (extra or [])
    return render_fleet_html({"ts": 0, "node_count": len(nodes), "online_count": len(hbs), "nodes": nodes,
                              "not_enrolled_count": sum(1 for n in (extra or []) if n["status"] == "not-enrolled")})


class FleetStatesTests(unittest.TestCase):
    def _burn(self, points: list[tuple[int, float]], free: float = 47.0) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            hp = os.path.join(tmp, "history.jsonl")
            now = int(time.time())
            with open(hp, "w", encoding="utf-8") as fh:
                for hours, gib in points:
                    fh.write(json.dumps({"ts": now - hours * 3600, "free_gb": gib}) + "\n")
            return compute_burn_metrics(free_gb=free, floor_gb=23.0, history_path=hp)

    def test_sparse_breach_is_real_but_the_rate_is_still_learning(self) -> None:
        burn = self._burn([(i, 10.0 + i) for i in range(5)], free=10.0)
        self.assertEqual(burn["days_to_floor"], 0.0)
        self.assertEqual(burn["gbpd_7d"], -1.0)
        hb = _hb(disk__free_gb=10.0)
        hb["burn"] = {k: burn[k] for k in hb["burn"]}
        self.assertTrue(validate_heartbeat(hb)[0])
        page = _page(hb)
        self.assertIn("BREACH", page)
        self.assertIn("BURN: LEARNING", page)
        self.assertNotIn("GiB/d", page)
        output = io.StringIO()
        with redirect_stdout(output):
            _print_human("heartbeat", hb, [], 1)
            _print_human("fleet", {"nodes": [{"heartbeat": hb}]}, [], 1)
        self.assertIn("burn7d=learning", output.getvalue())
        self.assertIn("burn=learning", output.getvalue())
        self.assertNotIn("-1.00G/d", output.getvalue())

    def test_rate_support_is_per_window_and_ignores_isolated_readings(self) -> None:
        # Five contiguous points and an orphan do not supply six usable observations.
        sparse = self._burn([(20, 55.0)] + [(i, 47.0 + i) for i in range(5)])
        self.assertEqual(sparse["days_to_floor"], -1.0)
        # Two recent readings imply 120 GiB/day but cannot override a supported weekly estimate.
        week = [(i, 47.0 + i / 4) for i in range(25, 38, 2)]
        burn = self._burn(week + [(1, 52.0), (0, 47.0)])
        self.assertEqual((burn["gbpd_24h"], burn["gbpd_7d"], burn["days_to_floor"]), (-1.0, 6.0, 4.0))
        flat = self._burn([(i, 47.0) for i in (12, 10, 8, 6, 3, 0)])
        self.assertEqual((flat["gbpd_24h"], flat["days_to_floor"]), (0.0, 999.0))

    def test_one_sample_is_learning_not_999_days(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hp = os.path.join(tmp, "history.jsonl")
            with open(hp, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": int(time.time()) - 60, "free_gb": 59.4, "free_struct_gb": 59.4}) + "\n")
            burn = compute_burn_metrics(free_gb=59.4, floor_gb=23.0, history_path=hp)
        self.assertEqual(burn["days_to_floor"], -1.0)
        hb = _hb(burn__days_to_floor=-1.0)
        self.assertTrue(validate_heartbeat(hb)[0])
        page = _page(hb)
        self.assertIn("BURN: LEARNING", page)
        self.assertNotIn("BREACH", page)  # -1 must never read as "under 2 days"
        self.assertNotIn("999.0", page)
        self.assertNotIn("TTF", page)
        self.assertEqual(_next_action_for_hb(hb)[1], "ok")

    def test_below_floor_is_never_learning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            burn = compute_burn_metrics(free_gb=10.0, floor_gb=23.0, history_path=os.path.join(tmp, "none.jsonl"))
        self.assertEqual(burn["days_to_floor"], 0.0)

    def test_stale_scan_turns_card_red_and_names_the_fix(self) -> None:
        hb = _hb(scan_age_s=5 * 3600)
        page = _page(hb)
        self.assertIn("SCAN STALE (5h)", page)
        self.assertIn(">STALE<", page)
        self.assertNotIn("All clear", page)
        act, sev = _next_action_for_hb(hb)
        self.assertEqual(sev, "warn")
        self.assertIn("doctor", act)
        self.assertIn("NO SCAN", _page(_hb(scan_age_s=-1)))

    def test_version_skew_is_flagged(self) -> None:
        self.assertIn("OLD v2.3.0", _page(_hb(ver="2.3.0")))
        self.assertNotIn("OLD v", _page(_hb()))

    def test_not_enrolled_nodes_are_listed_not_fetched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fleet.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                # an ssh target that would hang if it were dialled: enrolled=false must skip it
                json.dump({"nodes": [{"id": "client-mac", "ssh": "203.0.113.9", "enrolled": False}]}, fh)
            t0 = time.time()
            fl = collect_fleet(Policy(policy_source="test-policy"), fleet_config_path=cfg)
            self.assertLess(time.time() - t0, 2.0)
        self.assertEqual(fl["not_enrolled_count"], 1)
        self.assertEqual(fl["nodes"][0]["status"], "not-enrolled")
        page = render_fleet_html(fl)
        self.assertIn("NOT ENROLLED", page)
        self.assertIn("0/0 online &middot; 1 not enrolled", page)
        self.assertNotIn("OFFLINE", page)


    def test_dir_named_logs_is_not_prunable(self) -> None:
        # A client's release scripts lived in builder/logs/ (PROJECT-KERNELS §9): a name is never a class.
        with tempfile.TemporaryDirectory() as tmp:
            logs = os.path.join(tmp, "builder", "logs")
            os.makedirs(logs)
            with open(os.path.join(logs, "release-go.sh"), "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            pol = Policy(policy_source="test-policy")
            self.assertNotIn(pol.classify(logs)[0], ("L1", "L1.5", "L2"))
            self.assertNotIn(pol.classify(os.path.join(logs, "release-go.sh"))[0], ("L1", "L1.5", "L2"))

    def test_mac_profiles_declare_chrome_code_sign_clone_only_on_darwin(self) -> None:
        from disk_os import fleet as fleet_mod

        for prof in ("mac-client", "mac-server"):
            caches = fleet_mod.build_profile_policy(prof, "/Users/user")["cache_paths"]
            clones = [c for c in caches if c.endswith("com.google.Chrome.code_sign_clone")]
            if fleet_mod.platform.system() == "Darwin":
                self.assertEqual(len(clones), 1)
                self.assertTrue(clones[0].startswith("/"))
            else:
                self.assertEqual(clones, [])


    def test_near_floor_while_learning_never_shows_negative_days(self) -> None:
        hb = _hb(disk__free_gb=27.9, burn__days_to_floor=-1.0)
        page = _page(hb)
        self.assertIn("NEAR FLOOR", page)
        self.assertNotIn("TTF -", page)
        self.assertNotIn("All clear", page)
        act, sev = _next_action_for_hb(hb)
        self.assertEqual(sev, "warn")
        self.assertIn("40%", act)


    def test_sparse_file_counts_allocated_bytes_not_its_cap(self) -> None:
        # A VM image with a 1 GiB cap holding 1 MiB must not read as 1 GiB in top/blame (client report, 5 Dec).
        from disk_os.scanner import _bounded_tree_size

        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "disk")
            with open(img, "wb") as fh:
                fh.write(b"x" * (1 << 20))
                fh.truncate(1 << 30)
            total, files, truncated = _bounded_tree_size(tmp, time.monotonic() + 10)
        self.assertEqual(files, 1)
        self.assertFalse(truncated)
        self.assertLess(total, 8 << 20)
        self.assertGreaterEqual(total, 1 << 20)

    def test_npm_cacache_is_declared_l1_and_scanned(self) -> None:
        from disk_os import fleet as fleet_mod

        for prof in ("mac-client", "mac-server", "linux-workstation"):
            pol = fleet_mod.build_profile_policy(prof, "/home/user")
            self.assertIn("/home/user/.npm/_cacache", pol["cache_paths"])
        for prof in ("mac-client", "mac-server"):
            self.assertIn("/home/user/.npm", fleet_mod.build_profile_policy(prof, "/home/user")["scan_roots"])


if __name__ == "__main__":
    unittest.main()
