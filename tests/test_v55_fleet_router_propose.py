"""Unit tests for v5.5 fleet parity, honest burn display, router, policy propose, and _activate timeouts."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from disk_os import fleet, fleet_plane, propose, router
from disk_os.policy import Policy
from disk_os.release import VERSION


def _hb(**over: object) -> dict:
    hb = {
        "v": 1, "node": "n1", "role": "linux-workstation", "os": "linux", "fs": "btrfs",
        "ts": int(time.time()), "scan_age_s": 300, "ver": VERSION,
        "disk": {"total_gb": 400.0, "free_gb": 120.0, "free_struct_gb": 120.0, "floor_gb": 30.0},
        "mem": {"avail_pct": 45.0, "swap_gb": 0.0, "psi10": 0.5},
        "vm": {"sparse_gb": 0.0, "reclaim_est_gb": 0.0},
        "db": {"largest_gb": 1.0, "freelist_pct": 0},
        "wt": {"n": 8, "idle48": 0, "hib_gb": 0.0},
        "burn": {"gbpd_24h": 2.0, "gbpd_7d": 2.0, "days_to_floor": 45.0},
        "ap": {"last_ok_h": 2.0, "reclaimed_gb_24h": 0.0, "p1": 0},
    }
    for key, val in over.items():
        if "__" in key:
            sec, field = key.split("__", 1)
            hb[sec][field] = val
        else:
            hb[key] = val
    return hb


def _v2_hb(ts: int, free_mib: int = 80000, state: int = 0) -> dict:
    return {
        "v": 2, "ts": ts, "free_mib": free_mib, "total_mib": 200000,
        "floor_mib": 20000, "ram_pct": 50, "swap_mib": 0, "state": state,
    }


class FleetParityTests(unittest.TestCase):
    def test_burn_text_exposes_24h_spike_and_handles_learning(self) -> None:
        self.assertEqual(
            fleet_plane.burn_text({"gbpd_24h": 54.42, "gbpd_7d": 6.31, "days_to_floor": 0.2}),
            "54.42G/d (24h) | 6.31G/d (7d)",
        )
        self.assertEqual(
            fleet_plane.burn_text({"gbpd_24h": 6.8, "gbpd_7d": 6.31, "days_to_floor": 5.0}),
            "6.31G/d",
        )
        self.assertEqual(
            fleet_plane.burn_text({"gbpd_24h": 12.0, "gbpd_7d": 10.5, "days_to_floor": 5.0}),
            "10.50G/d",
        )
        self.assertEqual(
            fleet_plane.burn_text({"gbpd_24h": 14.25, "gbpd_7d": -1.0, "days_to_floor": -1.0}),
            "24h=14.25G/d",
        )
        self.assertEqual(
            fleet_plane.burn_text({"gbpd_24h": -1.0, "gbpd_7d": -1.0, "days_to_floor": 0.0}),
            "learning",
        )
        self.assertEqual(
            fleet_plane.burn_text({"gbpd_24h": True, "gbpd_7d": float("nan"), "days_to_floor": -1.0}),
            "learning",
        )
        hb = _hb(burn__gbpd_24h=54.42, burn__gbpd_7d=6.31, burn__days_to_floor=0.2)
        page = fleet_plane.render_fleet_html({
            "ts": int(time.time()), "node_count": 1, "online_count": 1,
            "nodes": [{"node": "n1", "status": "ok", "heartbeat": hb}],
        })
        self.assertIn("54.42G/d (24h) | 6.31G/d (7d)", page)

    def test_burn_text_html_escapes_and_handles_24h_while_7d_learning(self) -> None:
        hb = _hb(burn__gbpd_24h=11.5, burn__gbpd_7d=-1.0, burn__days_to_floor=-1.0)
        page = fleet_plane.render_fleet_html({
            "ts": int(time.time()), "node_count": 1, "online_count": 1,
            "nodes": [{"node": "n1", "status": "ok", "heartbeat": hb}],
        })
        self.assertIn("24h=11.50G/d (7d learning)", page)
        self.assertIn("BURN: LEARNING", page)

    def test_canonical_id_validated_and_local_only_never_ssh_probed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fleet.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({
                    "nodes": [
                        {"id": "n0", "canonical_id": "host-alpha", "ssh": None, "label": "Alpha"},
                        {"id": "c1", "canonical_id": "../evil<xss>", "ssh": "peer.invalid", "profile": fleet.LOCAL_ONLY},
                    ]
                }, fh)
            fake_hb = _hb(node="n0")
            with mock.patch.object(fleet_plane, "build_heartbeat", return_value=fake_hb), \
                 mock.patch.object(fleet_plane, "_fetch_remote_heartbeat", side_effect=AssertionError("must not SSH probe")):
                fl = fleet_plane.collect_fleet(Policy(policy_source="test"), fleet_config_path=cfg)
            self.assertEqual(fl["online_count"], 1)
            self.assertEqual(fl["local_only_count"], 1)
            by_node = {n["node"]: n for n in fl["nodes"]}
            self.assertEqual(by_node["n0"]["canonical_id"], "host-alpha")
            self.assertNotIn("canonical_id", by_node["c1"])
            self.assertEqual(by_node["c1"]["status"], "local-only")
            page = fleet_plane.render_fleet_html(fl)
            self.assertIn("host-alpha", page)
            self.assertIn("LOCAL-ONLY", page)
            self.assertNotIn("<xss>", page)
            self.assertNotIn("OFFLINE (local-only)", page)

    def test_node_id_casing_aligned_and_labels_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fleet.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"nodes": [{"id": "NodeA", "canonical_id": "canon-a", "label": "Host Alpha"}]}, fh)
            labels = fleet_plane.node_labels(cfg)
            self.assertEqual(labels["NodeA"], "Host Alpha")
            self.assertEqual(labels["nodea"], "Host Alpha")
            self.assertEqual(labels["canon-a"], "Host Alpha")
            hb = _hb(node="nodea")
            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(hb))) as run_mock:
                res = fleet_plane._fetch_remote_heartbeat({"id": "NodeA", "ssh": "peer-a"})
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["node"], "nodea")
            self.assertIn("--node nodea", run_mock.call_args[0][0][-1])

    def test_v2_stale_numeric_hb_flagged_and_linux_vps_autopilot_suppressed(self) -> None:
        now = int(time.time())
        stale_v2 = _v2_hb(ts=now - 10 * 3600)
        vps_hb = _hb(node="vps1", role="linux-vps", ap__last_ok_h=999.0)
        page = fleet_plane.render_fleet_html({
            "ts": now, "node_count": 2, "online_count": 2,
            "nodes": [
                {"node": "c1", "canonical_id": "client-one", "status": "ok", "heartbeat": stale_v2},
                {"node": "vps1", "status": "ok", "heartbeat": vps_hb},
            ],
        })
        self.assertIn("STALE HB (10h)", page)
        self.assertIn("client-one", page)
        self.assertNotIn("AUTOPILOT 999h AGO", page)
        self.assertIn("OBSERVE-ONLY", page)

        # Sorting in collect_fleet must rank stale v2 ahead of fresh v2.
        fresh_v2 = _v2_hb(ts=now)
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fleet.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"nodes": [{"id": "fresh", "ssh": "a"}, {"id": "stale", "ssh": "b"}]}, fh)

            def _fake_fetch(entry: dict) -> dict:
                hb = fresh_v2 if entry["id"] == "fresh" else stale_v2
                return {"node": entry["id"], "status": "ok", "heartbeat": hb}

            with mock.patch.object(fleet_plane, "_fetch_remote_heartbeat", side_effect=_fake_fetch):
                fl = fleet_plane.collect_fleet(Policy(policy_source="test"), fleet_config_path=cfg)
        self.assertEqual([n["node"] for n in fl["nodes"]], ["stale", "fresh"])

    def test_next_action_flags_stale_hb_and_keeps_cpu_ram_pressure_visible(self) -> None:
        now = int(time.time())
        stale_swap = _hb(ts=now - 5 * 3600, mem__swap_gb=7.5, mem__avail_pct=20.0)
        act, sev = fleet_plane._next_action_for_hb(stale_swap)
        self.assertEqual(sev, "warn")
        self.assertIn("STALE heartbeat (5h old)", act)
        self.assertIn("7.5 GiB swap", act)

        watch_cpu = _hb(disk__free_gb=35.0, disk__floor_gb=30.0, mem__avail_pct=12.0, mem__swap_gb=6.5)
        watch_cpu["cpu"] = {"cores_total": 8, "cores_idle": 0.4}
        act2, sev2 = fleet_plane._next_action_for_hb(watch_cpu)
        self.assertEqual(sev2, "warn")
        self.assertIn("6.5 GiB swap", act2)
        self.assertIn("12% RAM free", act2)
        self.assertIn("CPU 5% idle", act2)

        ram_stale = _hb(ts=now - 4 * 3600, mem__avail_pct=4.0)
        act3, sev3 = fleet_plane._next_action_for_hb(ram_stale)
        self.assertEqual(sev3, "crit")
        self.assertIn("stale heartbeat, 4h old", act3)

    def test_fleet_activate_passes_timeout_and_survives_hang(self) -> None:
        with mock.patch("disk_os.fleet.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")) as m_run:
            act_mac = fleet._activate(["com.siso.disk-guard.plist"], "/tmp/sched", "Darwin", restart={"com.siso.disk-guard.plist"})
        self.assertEqual(act_mac, ["com.siso.disk-guard.plist"])
        self.assertTrue(all(call.kwargs.get("timeout") == 30 for call in m_run.call_args_list))

        with mock.patch("disk_os.fleet.shutil.which", return_value="/usr/bin/systemctl"), \
             mock.patch("disk_os.fleet.subprocess.run", side_effect=subprocess.TimeoutExpired(["systemctl"], 30)) as m_lin:
            act_lin = fleet._activate(["siso-disk-guard.timer"], "/tmp/sched", "Linux", restart={"siso-disk-guard.timer"})
        self.assertEqual(act_lin, [])
        self.assertTrue(all(call.kwargs.get("timeout") == 30 for call in m_lin.call_args_list))


class RouterTests(unittest.TestCase):
    def test_read_ci_hold_missing_active_cleared_and_malformed(self) -> None:
        self.assertEqual(router.read_ci_hold(None), {"held": False, "reason": "", "source": ""})
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "nope.json")
            self.assertEqual(router.read_ci_hold(missing), {"held": False, "reason": "", "source": ""})

            stopped = os.path.join(tmp, "stopped.json")
            with open(stopped, "w", encoding="utf-8") as fh:
                json.dump({"at": "2026-12-25T00:00:00Z", "stopped": {"why": "quota exhausted"}, "held": {}}, fh)
            res = router.read_ci_hold(stopped)
            self.assertTrue(res["held"])
            self.assertIn("quota exhausted", res["reason"])
            self.assertEqual(res["source"], stopped)

            cleared = os.path.join(tmp, "cleared.json")
            with open(cleared, "w", encoding="utf-8") as fh:
                json.dump({"at": "2026-12-25T00:00:00Z", "stopped": {}, "held": {}}, fh)
            self.assertFalse(router.read_ci_hold(cleared)["held"])

            bad = os.path.join(tmp, "bad.json")
            with open(bad, "w", encoding="utf-8") as fh:
                fh.write("{not-json")
            bad_res = router.read_ci_hold(bad)
            self.assertTrue(bad_res["held"])
            self.assertEqual(bad_res["reason"], "unreadable ci hold file")

    def test_ci_hold_blocks_ci_routing_and_falls_back_to_host_or_wait(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hold = os.path.join(tmp, "hold.json")
            with open(hold, "w", encoding="utf-8") as fh:
                json.dump({"stopped": {"why": "budget cap"}}, fh)
            pol = SimpleNamespace(elsewhere="ci-run --job test", ci_hold_file=hold, profile="linux-workstation")

            # No eligible hosts + held CI -> WAIT, command empty, blocked reason recorded.
            res_wait = router.route(pol, need="ci", fleet_data={"nodes": []})
            self.assertEqual(res_wait["decision"], "wait")
            self.assertEqual(res_wait["command"], "")
            self.assertEqual(res_wait["ci_blocked_reason"], "budget cap")

            # Healthy host available + held CI -> route to host instead of CI.
            fl = {"nodes": [{"node": "n1", "canonical_id": "worker-a", "status": "ok", "heartbeat": _hb(node="n1")}]}
            res_host = router.route(pol, need="ci", fleet_data=fl)
            self.assertEqual(res_host["decision"], "remote")
            self.assertEqual(res_host["target"], "worker-a")
            self.assertEqual(res_host["ci_blocked_reason"], "budget cap")

            # Clear hold -> route to CI.
            with open(hold, "w", encoding="utf-8") as fh:
                json.dump({"stopped": {}, "held": {}}, fh)
            res_ci = router.route(pol, need="ci", fleet_data={"nodes": []})
            self.assertEqual(res_ci["decision"], "ci")
            self.assertEqual(res_ci["command"], "ci-run --job test")

    def test_cpu_ram_jobs_avoid_saturated_and_stale_hosts_even_with_disk_free(self) -> None:
        now = int(time.time())
        cfg_data = {
            "nodes": [
                {"id": "n0", "canonical_id": "local-box", "ssh": None},
                {"id": "n1", "canonical_id": "swap-heavy", "ssh": "peer-swap"},
                {"id": "n2", "canonical_id": "stale-box", "ssh": "peer-stale"},
                {"id": "n3", "canonical_id": "private-mac", "ssh": "peer-mac", "profile": fleet.LOCAL_ONLY},
                {"id": "n4", "canonical_id": "no-ssh", "ssh": None, "enrolled": False},
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            cfg = os.path.join(tmp, "fleet.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump(cfg_data, fh)
            fl = {
                "nodes": [
                    {
                        "node": "n1", "status": "ok",
                        "heartbeat": _hb(node="n1", disk__free_gb=500.0, mem__swap_gb=8.0, mem__avail_pct=30.0),
                    },
                    {
                        "node": "n2", "status": "ok",
                        "heartbeat": _hb(node="n2", ts=now - 10800, disk__free_gb=500.0, mem__avail_pct=80.0),
                    },
                    {"node": "n3", "status": "local-only", "heartbeat": None},
                ]
            }
            local_sat = {
                "disk": {"total_bytes": 500 * 1024**3, "free_bytes": 300 * 1024**3},
                "memory": {"host_avail_pct": 10.0, "swap_on_disk_bytes": 5 * 1024**3, "psi_mem_avg10": 5.0},
                "cpu": {"cores_total": 8, "cores_idle": 0.5},
            }
            pol = SimpleNamespace(elsewhere="", ci_hold_file="", profile="linux-workstation")
            with mock.patch("subprocess.run", side_effect=AssertionError("router must never shell out or SSH")):
                res_cpu = router.route(pol, need="cpu", fleet_config_path=cfg, fleet_data=fl, local_pressure=local_sat)
            self.assertEqual(res_cpu["decision"], "wait")
            self.assertEqual(res_cpu["command"], "")
            reasons_by_target = {c["target"]: c["reasons"] for c in res_cpu["candidates"]}
            self.assertIn("high-swap", reasons_by_target["swap-heavy"])
            self.assertTrue(any(r.startswith("stale-heartbeat:") for r in reasons_by_target["stale-box"]))
            self.assertIn("local-only-peer", reasons_by_target["private-mac"])
            self.assertIn("cpu-saturated", reasons_by_target["local-box"])

            # Add a genuinely healthy peer and verify it wins.
            fl["nodes"].append({
                "node": "n5", "canonical_id": "good-peer", "ssh": "peer-good", "status": "ok",
                "heartbeat": _hb(node="n5", disk__free_gb=150.0, mem__avail_pct=65.0, mem__swap_gb=0.0),
            })
            res_ok = router.route(pol, need="ram", fleet_config_path=cfg, fleet_data=fl, local_pressure=local_sat)
            self.assertEqual(res_ok["decision"], "remote")
            self.assertEqual(res_ok["target"], "good-peer")
            self.assertEqual(res_ok["command"], "ssh -- peer-good")
            text = router.format_route(res_ok)
            self.assertIn("REMOTE -> good-peer", text)

    def test_invalid_need_raises(self) -> None:
        with self.assertRaises(ValueError):
            router.route(SimpleNamespace(elsewhere=""), need="gpu")


class ProposeTests(unittest.TestCase):
    def test_propose_is_read_only_and_covers_all_sources(self) -> None:
        with tempfile.TemporaryDirectory() as raw_tmp:
            tmp = os.path.realpath(raw_tmp)
            cache_dir = os.path.join(tmp, ".cache")
            state_dir = os.path.join(tmp, ".local", "state")
            os.makedirs(cache_dir)
            os.makedirs(state_dir)

            # Versioned build cache with 6 hex/semver subdirs.
            ver_cache = os.path.join(cache_dir, "builds")
            for sub in ("a1b2c3d", "deadbeef", "0123456789", "v1.2.3", "2.0.1-rc1", "build-99aa88bb"):
                os.makedirs(os.path.join(ver_cache, sub))

            # Uncovered large dir (>= 512 MiB via mocked _bounded_tree_size).
            big_dir = os.path.join(cache_dir, "huge-cache")
            os.makedirs(big_dir)

            # Covered cache dir and sacred L0 dir must be skipped.
            covered = os.path.join(cache_dir, "already-covered")
            os.makedirs(covered)
            sacred = os.path.join(cache_dir, "keep-sacred")
            os.makedirs(sacred)
            own_state = os.path.join(state_dir, "siso-disk")
            os.makedirs(own_state)

            # Existing uv cache dir for safe native prune suggestion.
            os.makedirs(os.path.join(cache_dir, "uv"))

            pol_path = os.path.join(tmp, "policy.json")
            with open(pol_path, "w", encoding="utf-8") as fh:
                json.dump({"cache_paths": [covered], "sacred_paths": [sacred]}, fh)
            before_mtime = os.path.getmtime(pol_path)
            before_content = Path(pol_path).read_text(encoding="utf-8")

            pol = Policy(
                cache_paths=(covered,),
                sacred_paths=(sacred,),
                policy_source=pol_path,
            )

            tmp_report = {
                "held": [
                    {"path": "/tmp/vitest-aaa111", "bytes": 1000},
                    {"path": "/tmp/vitest-bbb222", "bytes": 2000},
                    {"path": "/tmp/vitest-ccc333", "bytes": 3000},
                    {"path": "/tmp/ssh-111", "bytes": 999},
                    {"path": "/tmp/ssh-222", "bytes": 999},
                    {"path": "/tmp/ssh-333", "bytes": 999},
                    {"path": "/tmp/systemd-a", "bytes": 999},
                    {"path": "/tmp/systemd-b", "bytes": 999},
                    {"path": "/tmp/systemd-c", "bytes": 999},
                    {"path": "/tmp/claude-1", "bytes": 999},
                    {"path": "/tmp/claude-2", "bytes": 999},
                    {"path": "/tmp/claude-3", "bytes": 999},
                    {"path": "/tmp/codex-1", "bytes": 999},
                    {"path": "/tmp/codex-2", "bytes": 999},
                    {"path": "/tmp/codex-3", "bytes": 999},
                    {"path": "/tmp/tmux-1", "bytes": 999},
                    {"path": "/tmp/tmux-2", "bytes": 999},
                    {"path": "/tmp/tmux-3", "bytes": 999},
                    {"path": "/tmp/org.chromium.1", "bytes": 999},
                    {"path": "/tmp/org.chromium.2", "bytes": 999},
                    {"path": "/tmp/org.chromium.3", "bytes": 999},
                ]
            }
            issues = [
                {"status": "open", "category": "storage", "title": "unowned /data/shared-artifacts", "seen_count": 2},
                {"status": "solved", "category": "cache", "fingerprint": "cache:uv-growth", "title": "uv cache grew", "seen_count": 1},
                {"status": "open", "category": "index", "fingerprint": "external-spotlight", "title": "spotlight high cpu", "seen_count": 1},
            ]
            idle_ram = [{"pid": 1234, "comm": "worker", "rss_mib": 1800, "reason": "idle 6h"}]

            def _fake_size(path: str, deadline: float) -> tuple[int, int, bool]:
                if path in (big_dir, covered, sacred, own_state):
                    return (600 * 1024 * 1024, 10, False)
                return (10 * 1024 * 1024, 6, False)

            with mock.patch.object(propose, "_bounded_tree_size", side_effect=_fake_size):
                out = propose.propose_policy(
                    pol, issues=issues, tmp_report=tmp_report, idle_ram_findings=idle_ram, home=tmp
                )

            self.assertTrue(out["read_only"])
            self.assertEqual(os.path.getmtime(pol_path), before_mtime)
            self.assertEqual(Path(pol_path).read_text(encoding="utf-8"), before_content)
            self.assertTrue(out["proposals"])
            self.assertTrue(all(p["review_required"] is True for p in out["proposals"]))

            kinds = {(p["kind"], json.dumps(p["value"], sort_keys=True)) for p in out["proposals"]}
            self.assertIn(("cache_keep_latest", json.dumps({"keep": 3, "root": ver_cache, "skip_open": True}, sort_keys=True)), kinds)
            self.assertIn(("cache_paths", json.dumps(big_dir)), kinds)
            self.assertNotIn(("cache_paths", json.dumps(covered)), kinds)
            self.assertNotIn(("cache_paths", json.dumps(sacred)), kinds)
            self.assertNotIn(("cache_paths", json.dumps(own_state)), kinds)

            tmp_vals = [p["value"] for p in out["proposals"] if p["kind"] == "tmp_classes"]
            self.assertEqual(tmp_vals, ["vitest-"])

            self.assertIn(("owners", json.dumps({"/data/shared-artifacts": "<owner>"})), kinds)
            self.assertIn(("emergency_native_prunes", json.dumps(["uv", "cache", "clean"])), kinds)
            self.assertTrue(any(p["kind"] == "review" and p["key"] == "external-spotlight" for p in out["proposals"]))

            adv = [p for p in out["proposals"] if p["kind"] == "advisory"]
            self.assertEqual(len(adv), 1)
            self.assertFalse(adv[0]["auto_kill"])

            text = propose.format_proposals(out)
            self.assertIn("read-only", text)
            self.assertIn("[REVIEW REQUIRED]", text)

    def test_propose_propagates_truncated_and_empty_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".cache", "one"))
            with mock.patch.object(propose, "_bounded_tree_size", return_value=(600 * 1024 * 1024, 10, True)):
                out = propose.propose_policy(Policy(policy_source="test"), home=tmp)
            self.assertTrue(out["truncated"])
            self.assertTrue(any(p["truncated"] for p in out["proposals"]))
            empty = propose.propose_policy(Policy(policy_source="test"), home=os.path.join(tmp, "missing-home"))
            self.assertEqual(empty["proposals"], [])
            self.assertIn("No proposals.", propose.format_proposals(empty))


if __name__ == "__main__":
    unittest.main()
