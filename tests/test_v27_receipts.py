"""Fleet contract: measured cleanup windows, real memory warnings and read-only advice."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from disk_os.fleet_plane import (
    _fetch_remote_heartbeat,
    _next_action_for_hb,
    build_heartbeat,
    collect_fleet,
    render_fleet_html,
    validate_heartbeat,
)
from disk_os.policy import Policy
from disk_os.tracker import record_autopilot_run


GIB = 1024**3


class ReceiptTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.now = int(time.time())
        self.runs = os.path.join(self.tmp, "runs.jsonl")
        self.policy = Policy(policy_source="test")
        self.pressure = {
            "os": "linux", "engine": "btrfs",
            "disk": {"total_bytes": 200 * GIB, "free_bytes": 70 * GIB, "free_structural_bytes": 71 * GIB},
            "memory": {"status": "ok", "avail_pct": 40, "psi_mem_avg10": 0.0, "swap_on_disk_bytes": GIB},
            "vm": {},
        }
        self.scan = {"scan_age_s": 10, "wt_n": 20, "wt_idle48": 0, "largest_db_gb": 1.0, "freelist_pct": 0}
        for mocker in (
            patch("disk_os.fleet_plane.time.time", return_value=self.now),
            patch("disk_os.fleet_plane.collect_pressure", return_value=self.pressure),
            patch("disk_os.fleet_plane._read_latest_scan_metrics", return_value=self.scan),
            patch.dict(os.environ, {"XDG_STATE_HOME": self.tmp}),
        ):
            mocker.start()
            self.addCleanup(mocker.stop)

    def receipt(self, **changes: object) -> None:
        r = {
            "ts": self.now - 3600, "mode": "apply", "machine": "redacted.example",
            "df_free_before_bytes": 25 * GIB, "df_free_after_bytes": round(25.26 * GIB),
            "total_reclaimed_bytes": round(173.43 * GIB), "l1_5_reclaimed_bytes": GIB,
        }
        record_autopilot_run({**r, **changes}, runs_path=self.runs)

    def heartbeat(self, **options: object) -> dict:
        return build_heartbeat(
            self.policy, runs_path=self.runs, history_path=os.path.join(self.tmp, "history"),
            issues_path=os.path.join(self.tmp, "issues"), record_history=False, **options,
        )

    def page(self, hb: dict) -> str:
        self.assertTrue(validate_heartbeat(hb)[0])
        page = render_fleet_html({"nodes": [{"node": "n1", "status": "ok", "heartbeat": hb}]})
        self.assertNotIn("RENDER ERROR", page)
        return page

    def test_signed_delta_once_per_applied_run(self) -> None:
        self.receipt()
        self.receipt()
        self.receipt(mode="dry-run", ts=self.now)
        self.receipt(ts=self.now + 1)
        self.receipt(ts=self.now - 86401)
        hb = self.heartbeat()
        self.assertEqual(hb["ap"], {"reclaimed_gb_24h": 0.26, "last_ok_h": 1.0, "p1": 0})
        self.assertEqual(hb["wt"]["hib_gb"], 1.0)  # logical bytes, kept separate
        self.assertIn("+0.26 GiB", self.page(hb))
        self.assertNotIn("173.43", self.page(hb))
        self.assertNotIn("redacted", json.dumps(hb))

        self.receipt(ts=self.now - 7200, df_free_after_bytes=24 * GIB)
        hb = self.heartbeat()
        self.assertEqual(hb["ap"]["reclaimed_gb_24h"], -0.74)
        self.assertEqual(hb["ap"]["last_ok_h"], 1.0)
        self.assertIn("-0.74 GiB", self.page(hb))
        self.assertNotIn("+-", self.page(hb))

    def test_no_arbitrary_last_fifty_cutoff_and_true_zero(self) -> None:
        self.receipt(df_free_after_bytes=25 * GIB)
        self.assertEqual(self.heartbeat()["ap"]["reclaimed_gb_24h"], 0)
        for i in range(55):
            self.receipt(ts=self.now - i, df_free_after_bytes=26 * GIB)
        self.assertEqual(self.heartbeat()["ap"]["reclaimed_gb_24h"], 55)

    def test_no_run_stale_or_incomplete_never_invents_zero(self) -> None:
        self.receipt(mode="dry-run")
        self.assertEqual(self.heartbeat()["ap"]["last_ok_h"], -1)
        self.assertIsNone(self.heartbeat()["ap"]["reclaimed_gb_24h"])
        self.receipt(ts=self.now - 2 * 86400)
        hb = self.heartbeat()
        self.assertEqual(hb["ap"]["last_ok_h"], 48)
        self.assertIsNone(hb["ap"]["reclaimed_gb_24h"])
        self.assertNotIn("All clear", self.page(hb))
        self.receipt(df_free_before_bytes=None)
        self.receipt(ts=self.now - 7200)
        self.receipt(df_free_after_bytes=True)
        self.receipt(ts="invalid")
        hb = self.heartbeat()
        self.assertIsNone(hb["ap"]["reclaimed_gb_24h"])
        self.assertIn("unknown", self.page(hb))
        self.assertNotIn("HEALTHY", self.page(hb))

    def test_legacy_heartbeat_is_never_presented_as_measured(self) -> None:
        self.receipt()
        hb = self.heartbeat()
        hb["ver"] = "2.6.0"
        hb["ap"]["reclaimed_gb_24h"] = 173.43
        page = self.page(hb)
        self.assertIn("legacy", page)
        self.assertNotIn("+173.43", page)
        self.assertNotIn("All clear", page)

    def test_missing_memory_or_swap_blocks_green_and_burn_sample(self) -> None:
        self.receipt()
        self.pressure["memory"] = {"status": "unavailable", "swap_on_disk_bytes": None}
        hb = self.heartbeat()
        self.assertIsNone(hb["mem"]["swap_gb"])
        self.assertNotIn("All clear", self.page(hb))
        self.assertNotIn("HEALTHY", self.page(hb))
        self.assertIn("unknown", self.page(hb))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "siso-disk")))  # no-record
        build_heartbeat(self.policy, runs_path=self.runs)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "siso-disk", "history.jsonl")))

    def test_replay_keeps_only_numeric_host_evidence_and_exact_raw_free_space(self) -> None:
        path = os.path.join(self.tmp, "history")
        self.pressure["disk"]["free_bytes"] += 777
        self.pressure["memory"].update(
            host_mem_total_bytes=16 * GIB, host_mem_avail_bytes=6 * GIB,
            mem_total_bytes=GIB, mem_avail_bytes=11, pressure_level=True,
            memorystatus_level="unavailable", other="redacted.example",
        )
        for _ in range(2):
            hb = build_heartbeat(self.policy, history_path=path, runs_path=self.runs)
        with open(path, encoding="utf-8") as fh:
            row = json.loads(fh.read())  # deduped to one sample
        self.assertEqual(row, {
            "ts": self.now, "free_gb": 70.0, "free_struct_gb": 71.0, "swap_gb": 1.0, "event": False,
            "ram_total_bytes": 16 * GIB, "ram_avail_bytes": 6 * GIB, "free_bytes": 70 * GIB + 777,
            "psi_mem_avg10": 0.0, "memorystatus_level": None, "pressure_level": None,
        })
        self.assertNotIn("ram_total_bytes", json.dumps(hb))
        self.assertNotIn("redacted", json.dumps(hb))

    def test_real_ram_pressure_beats_routine_disk_hints_and_never_shows_green(self) -> None:
        self.receipt()
        self.scan["largest_db_gb"] = 20.0
        for key, value in (("avail_pct", 3), ("psi_mem_avg10", 25.0)):
            with self.subTest(key=key), patch.dict(self.pressure["memory"], {key: value}):
                hb = self.heartbeat()
                action, severity = _next_action_for_hb(hb)
                self.assertIn("siso-disk pressure", action)
                self.assertEqual(severity, "crit")
                self.assertNotIn("HEALTHY", self.page(hb))

        self.pressure["memory"].update(avail_pct=1, host_avail_pct=37)  # small heartbeat service cgroup
        self.assertEqual(self.heartbeat()["mem"]["avail_pct"], 37)

    def test_mac_pressure_alert_is_sanitized_and_default_floor_matches_guard(self) -> None:
        self.receipt()
        self.pressure["os"] = "darwin"
        self.pressure["memory"].update(psi_mem_avg10=None, pressure_level=1)
        healthy = self.heartbeat(role="mac-server")
        self.assertEqual(healthy["disk"]["floor_gb"], 30)
        self.assertEqual(set(healthy["mem"]), {"avail_pct", "swap_gb", "psi10"})
        self.assertEqual(self.heartbeat(role="mac-server", floor_gb=45)["disk"]["floor_gb"], 45)
        for changes in ({"pressure_level": 4}, {"pressure_level": 2}, {"memorystatus_level": 12}):
            with self.subTest(changes=changes), patch.dict(self.pressure["memory"], changes):
                hb = self.heartbeat(role="mac-server")
                self.assertLessEqual(len(json.dumps(hb, separators=(",", ":")).encode()), 1024)
                self.assertIn("siso-disk pressure", _next_action_for_hb(hb)[0])
                self.assertNotIn("HEALTHY", self.page(hb))
                hb["mem"]["pressure_level"] = "other"
                self.assertFalse(validate_heartbeat(hb)[0])

    def test_observe_only_never_recommends_apply_and_high_issues_count(self) -> None:
        with open(os.path.join(self.tmp, "issues"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"status": "open", "severity": "HIGH"}) + "\n")
        self.scan["wt_idle48"] = 15
        hb = self.heartbeat(role="linux-vps")
        self.assertEqual(hb["ap"]["p1"], 1)
        self.assertNotIn("--apply", self.page(hb))
        hb["disk"]["free_gb"] = 9
        self.assertEqual(_next_action_for_hb(hb)[1], "crit")
        self.assertNotIn("--apply", self.page(hb))

    def test_fleet_orders_ram_emergency_ahead_of_long_runway(self) -> None:
        self.receipt()
        cfg = os.path.join(self.tmp, "fleet.json")
        with open(cfg, "w", encoding="utf-8") as fh:
            json.dump({"nodes": [{"id": "a"}, {"id": "b"}]}, fh)
        healthy = self.heartbeat(node_id="a")
        urgent = self.heartbeat(node_id="b")
        urgent["mem"]["psi10"] = 28
        with patch("disk_os.fleet_plane.build_heartbeat", side_effect=[healthy, urgent]):
            fleet = collect_fleet(self.policy, fleet_config_path=cfg)
        self.assertEqual(fleet["nodes"][0]["node"], "b")

    def test_rounding_and_bad_values_cannot_clear_a_breach(self) -> None:
        self.pressure["disk"]["free_bytes"] = 25 * GIB - 1
        hb = self.heartbeat(role="linux-workstation")
        self.assertEqual(_next_action_for_hb(hb)[1], "crit")
        for key, value in (("avail_pct", 190), ("psi10", -1), ("swap_gb", -1)):
            with patch.dict(hb["mem"], {key: value}):
                self.assertFalse(validate_heartbeat(hb)[0])

    def test_local_write_failure_is_visible_without_echoing_path(self) -> None:
        with self.assertRaisesRegex(ValueError, "^could not save local heartbeat$"):
            self.heartbeat(heartbeat_path=self.tmp)

    def test_unspecified_roles_defer_to_installed_profile(self) -> None:
        with patch("disk_os.fleet_plane.installed_profile", return_value="linux-vps"):
            fl = collect_fleet(self.policy, fleet_config_path=os.path.join(self.tmp, "absent"))
            self.assertEqual(fl["nodes"][0]["heartbeat"]["role"], "linux-vps")
        with patch("disk_os.fleet_plane.subprocess.run") as ssh:
            ssh.return_value.returncode = 1
            _fetch_remote_heartbeat({"id": "n1", "ssh": "remote"})
            self.assertNotIn("--role", ssh.call_args.args[0][-1])
            self.assertNotIn("--floor", ssh.call_args.args[0][-1])


if __name__ == "__main__":
    unittest.main()
