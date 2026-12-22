"""A machine that is nearly full reaches the person at the desk, once, and again only when it gets much worse."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from disk_os.fleet import _render_systemd_units
from disk_os.fleet_plane import notify_low_disks


def _fleet(**free_gb: float) -> dict:
    return {"nodes": [{"node": n, "heartbeat": {"v": 1, "disk": {"free_gb": gb}}} for n, gb in free_gb.items()]}


class LowDiskNoticeTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = os.path.join(tmp.name, "state", "low-disk-notices.json")
        self.screen: list[str] = []

    def run_at(self, hour: float, fleet: dict, works: bool = True) -> list[str]:
        def notify(title: str, body: str) -> bool:
            self.screen.append(title)
            return works
        self.screen.clear()
        notify_low_disks(fleet, 15, {"n1": "builder"}, self.state, hour * 3600, notify)
        return self.screen

    def test_only_machines_under_the_limit_by_their_own_name(self) -> None:
        self.assertEqual(self.run_at(0, _fleet(n0=15.0, n1=9.6)), ["builder has 10 GB free"])

    def test_once_a_day_unless_free_space_halves(self) -> None:
        self.assertEqual(len(self.run_at(0, _fleet(n1=12))), 1)
        self.assertEqual(self.run_at(1, _fleet(n1=7)), [])
        self.assertEqual(len(self.run_at(2, _fleet(n1=6))), 1)
        self.assertEqual(self.run_at(25, _fleet(n1=5)), [])
        self.assertEqual(len(self.run_at(26, _fleet(n1=5))), 1)

    def test_a_notice_nobody_saw_is_tried_again(self) -> None:
        self.assertEqual(len(self.run_at(0, _fleet(n1=9), works=False)), 1)
        self.assertEqual(len(self.run_at(0.25, _fleet(n1=9))), 1)
        self.assertEqual(self.run_at(0.5, _fleet(n1=9)), [])

    def test_unreachable_and_small_heartbeat_machines(self) -> None:
        fleet = {"nodes": [{"node": "n1", "heartbeat": None}, {"node": "n2", "heartbeat": {"v": 2, "free_mib": 4096}}]}
        self.assertEqual(self.run_at(0, fleet), ["n2 has 4 GB free"])

    def test_the_desk_machine_checks_before_its_own_guard(self) -> None:
        unit = _render_systemd_units("/bin/siso-disk")["siso-disk-guard.service"]
        self.assertLess(unit.index("ExecStart=-/bin/siso-disk fleet --notify-below 15"), unit.index("ExecStart=/bin/siso-disk guard"))


if __name__ == "__main__":
    unittest.main()
