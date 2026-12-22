import json
import os
import socket
import tempfile
import time
import unittest

from disk_os import fleet, policy as policy_mod, reapers, tmpwatch


class EphemeralHarnessTmpwatchTests(unittest.TestCase):
    def test_dead_ephemeral_pg_dir_reaped_despite_socket_db_and_size(self):
        with tempfile.TemporaryDirectory() as root:
            # Create a dead harness dir with stale PG socket, synthetic .db, dead owner.pid, and 512 KiB file
            d = os.path.join(root, "db-AbCd12")  # short: macOS allows 104 characters for the socket below
            os.makedirs(d)
            with open(os.path.join(d, "owner.pid"), "w") as fh:
                fh.write("99999999\n")
            with open(os.path.join(d, "client.db"), "wb") as fh:
                fh.write(b"x" * 2048)
            sock_path = os.path.join(d, ".s.PGSQL.5432")
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.bind(sock_path)
            finally:
                s.close()
            old = time.time() - 7200
            for cur, dirs, files in os.walk(d):
                for fn in files:
                    os.utime(os.path.join(cur, fn), (old, old))
                os.utime(cur, (old, old))

            raw = fleet.build_profile_policy("linux-workstation", root)
            raw["tmp_roots"] = [root]
            raw["tmp_classes"]["ephemeral_harness"].append("db-")
            pol_path = os.path.join(root, "policy.json")
            with open(pol_path, "w") as fh:
                json.dump(raw, fh)
            pol = policy_mod.Policy.load(pol_path)

            # Force entry_cap tiny (100 bytes) to prove ephemeral_harness bypasses 50 MiB rescue cap!
            res = tmpwatch.sweep_tmp(pol, None, apply=True, entry_cap=100)
            self.assertFalse(os.path.exists(d), f"dead ephemeral_harness dir should be reaped, got: {res}")

    def test_live_owner_or_pg_pid_holds_ephemeral_harness(self):
        with tempfile.TemporaryDirectory() as root:
            d = os.path.join(root, "playwright_chromiumdev_profile-XyZ987")
            os.makedirs(d)
            with open(os.path.join(d, "postmaster.pid"), "w") as fh:
                fh.write(f"{os.getpid()}\n")
            old = time.time() - 7200
            os.utime(os.path.join(d, "postmaster.pid"), (old, old))
            os.utime(d, (old, old))

            raw = fleet.build_profile_policy("linux-workstation", root)
            raw["tmp_roots"] = [root]
            pol_path = os.path.join(root, "policy.json")
            with open(pol_path, "w") as fh:
                json.dump(raw, fh)
            pol = policy_mod.Policy.load(pol_path)
            res = tmpwatch.sweep_tmp(pol, None, apply=True)
            self.assertTrue(os.path.exists(d), "live PG postmaster dir MUST be held fail-closed")
            reasons = [h.get("reason") for h in res.get("held", [])]
            self.assertTrue(
                any(r in ("live-owner-or-pg", "live-process") for r in reasons),
                f"expected live hold reason, got {reasons}",
            )

    def test_linux_policy_includes_dev_shm_and_no_budget_120_bug(self):
        raw = fleet.build_profile_policy("linux-workstation", "/home/example")
        self.assertIn("/dev/shm", raw["tmp_roots"])
        self.assertIn("ephemeral_harness", raw["tmp_classes"])
        units = fleet._render_systemd_units("/home/example/.local/bin/siso-disk", "linux-workstation")
        self.assertNotIn("--budget 120", units["siso-disk-autopilot.service"])
        la = fleet._render_launchagents("/Users/example/.local/bin/siso-disk", "/Users/example", "mac-server")
        self.assertNotIn("--budget 120", la["com.siso.disk-autopilot.plist"])

    def test_random_suffix_accepts_python_mkdtemp_underscores_and_mac_server_has_full_classes(self):
        self.assertTrue(tmpwatch._random_suffix("ci-run-sguj8j_i"))
        self.assertTrue(tmpwatch._random_suffix("conf-receipt-buzrgokx"))
        self.assertFalse(tmpwatch._random_suffix("foo-cache"))
        mac = fleet.build_profile_policy("mac-server", "/Users/example")
        for cls in ("cache", "spool", "ephemeral_harness", "fixture"):
            self.assertIn(cls, mac["tmp_classes"])

    def test_mac_profiles_have_15m_guard_ssh_fallback_and_browser_tmp_classes(self):
        for prof in ("mac-server", "mac-client", fleet.LOCAL_ONLY):
            pol = fleet.build_profile_policy(prof, "/Users/example")
            self.assertIn("/tmp", pol["tmp_roots"])
            eh = pol["tmp_classes"]["ephemeral_harness"]
            self.assertIn("puppeteer_dev_chrome_profile-", eh)
            units = fleet._render_launchagents("/Users/example/.local/bin/siso-disk", "/Users/example", prof)
            self.assertIn("com.siso.disk-guard.plist", units)
            self.assertIn("<integer>900</integer>", units["com.siso.disk-guard.plist"])
        srv_units = fleet._render_launchagents("/Users/example/.local/bin/siso-disk", "/Users/example", "mac-server")
        self.assertIn('[ "$rc" -eq 255 ]', srv_units["com.siso.disk-guard.plist"])

    def test_detect_orphaned_headless_browsers_is_fail_closed(self):
        home_tmp = os.path.expanduser("~/tmp")
        ps_raw = "\n".join([
            # User foreground Chrome -> untouched
            "  387     1 38416 06-10:00:00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            # T3 server-browser chrome-headless-shell (.t3/userdata) -> untouched
            "80844 59959 11040 01-07:00:00 /Users/me/.t3/tools/chrome-headless-shell --headless --user-data-dir=/Users/me/.t3/userdata/server-browser/profiles/default about:blank",
            # Live test parent -> untouched
            " 9101  9100 85000    00:25:00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --headless=new --user-data-dir=/tmp/playwright_Live01 about:blank",
            # Young (<10m) -> untouched
            " 9201     1 85000       02:00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --headless=new --user-data-dir=/tmp/puppeteer_dev_chrome_profile-Fresh1/p-1 about:blank",
            # Old PPID=1 with active CDP client -> untouched
            " 9301     1 85000    01:00:00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --headless=new --user-data-dir=/tmp/playwright_ActiveCdp about:blank",
            # Orphaned 0-CDP-client headless test Chrome + 2 helpers -> detected
            f" 9401     1 40960    03:40:00 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --headless=new --user-data-dir={home_tmp}/puppeteer_dev_chrome_profile-Leak1/p-1 about:blank",
            f" 9402  9401 20480    03:40:00 /Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper --type=gpu-process --user-data-dir={home_tmp}/puppeteer_dev_chrome_profile-Leak1/p-1",
            f" 9403  9401 30720    03:40:00 /Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer) --type=renderer --user-data-dir={home_tmp}/puppeteer_dev_chrome_profile-Leak1/p-1",
        ])
        rows = reapers.parse_browser_ps_rows(ps_raw)
        orphans = reapers.detect_orphaned_headless_browsers(
            procs=rows,
            min_age_s=600,
            has_cdp_client=lambda pid: pid == 9301,
        )
        self.assertEqual([o["pid"] for o in orphans], [9401])
        self.assertEqual(sorted(orphans[0]["helper_pids"]), [9402, 9403])
        self.assertEqual(orphans[0]["rss_bytes"], (40960 + 20480 + 30720) * 1024)


if __name__ == "__main__":
    unittest.main()
