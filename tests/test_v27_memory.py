"""Memory evidence for workload admission. Kernel fixtures use real files on both platforms."""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from disk_os import pressure


class MemoryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, path: str, data: str) -> None:
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8")

    def linux(self) -> dict:
        return pressure._probe_linux_memory(self.root / "proc", self.root / "sys")

    def test_visible_cgroup_ancestors_cap_capacity_and_headroom_independently(self) -> None:
        self.write("proc/meminfo", "MemTotal: 8192 kB\nMemAvailable: 6144 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
        self.write("proc/swaps", "Filename Type Size Used Priority\n")
        self.write("proc/self/cgroup", "0::/pool/job\n")
        self.write("sys/fs/cgroup/pool/job/memory.max", "2097152")
        self.write("sys/fs/cgroup/pool/job/memory.current", "1048576")
        self.write("sys/fs/cgroup/pool/memory.max", "4194304")
        self.write("sys/fs/cgroup/pool/memory.current", "4063232")
        mem = self.linux()
        self.assertEqual(mem["status"], "ok")
        self.assertEqual(mem["host_avail_pct"], 75)
        self.assertEqual(mem["mem_total_bytes"], 2097152)
        self.assertEqual(mem["mem_avail_bytes"], 131072)
        self.assertEqual(mem["mem_source"], "memavailable_cgroup_v2")
        self.assertEqual(pressure.memory_pressure_reasons(mem), ["memory-low"])
        self.write("sys/fs/cgroup/pool/memory.current", "4194305")
        self.assertEqual(self.linux()["mem_avail_bytes"], 0)
        self.write("sys/fs/cgroup/pool/memory.current", "bad counter")
        self.assertIsNone(self.linux()["mem_avail_bytes"])

    def test_namespace_root_and_host_ceilings(self) -> None:
        self.write("proc/meminfo", "MemTotal: 8192 kB\nMemAvailable: 512 kB\n")
        self.write("proc/self/cgroup", "0::/\n")
        self.write("sys/fs/cgroup/memory.max", "1048576")
        self.write("sys/fs/cgroup/memory.current", "0")
        mem = self.linux()
        self.assertEqual(mem["mem_avail_bytes"], 524288)
        self.assertEqual(mem["avail_pct"], 50.0)
        self.assertEqual(pressure.memory_pressure_reasons(mem), ["memory-low"])  # host under 10%
        self.write("sys/fs/cgroup/memory.max", "max")
        self.assertEqual(self.linux()["mem_total_bytes"], 8192 * 1024)
        self.write("proc/self/cgroup", "0::/../other\n")
        self.assertIsNone(self.linux()["mem_avail_bytes"])

    def test_missing_or_invalid_inputs_do_not_invent_zero_readings(self) -> None:
        self.assertEqual(self.linux()["status"], "unavailable")
        self.write("proc/meminfo", "MemTotal: 2048 kB\nSwapTotal: 2048 kB\n")
        self.write("proc/swaps", "Filename Type Size Used Priority\n/dev/disk partition 100 wrong 5\n")
        mem = self.linux()
        self.assertEqual(mem["status"], "partial")
        for key in ("mem_avail_bytes", "avail_pct", "swap_used_bytes", "swap_on_disk_bytes", "psi_mem_avg10"):
            self.assertIsNone(mem[key], key)
        self.assertEqual(pressure.memory_pressure_reasons(mem), [])
        self.write("proc/meminfo", "MemTotal: 2048 kB\nMemAvailable: 1024 kB\n")
        self.write("sys/fs/cgroup/cgroup.controllers", "memory")
        self.assertIsNone(self.linux()["mem_avail_bytes"])  # hidden v2 membership

    def test_zram_is_not_disk_or_potential_disk_reclaim(self) -> None:
        self.write("proc/meminfo", "MemTotal: 2048 kB\nMemAvailable: 512 kB\nSwapTotal: 256 kB\nSwapFree: 128 kB\n")
        self.write("proc/swaps", "Filename Type Size Used Priority\n/dev/zram0 partition 128 96 5\n/zram.swap file 128 32 3\n")
        self.write("sys/block/zram0/mm_stat", "98304 12800 16384\n")
        self.write("proc/pressure/memory", "some avg10=20.00 avg60=3.00 avg300=1.00 total=1234\n")
        mem = self.linux()
        self.assertEqual(mem["swap_used_bytes"], 128 * 1024)
        self.assertEqual(mem["swap_on_disk_bytes"], 32 * 1024)
        self.assertEqual(mem["zram_compr_bytes"], 12800)
        self.assertEqual(pressure.memory_pressure_reasons(mem), ["memory-psi"])
        with mock.patch.object(pressure.platform, "system", return_value="Linux"), \
             mock.patch.object(pressure, "collect_memory", return_value=mem), \
             mock.patch.object(pressure, "_probe_docker", return_value={}), \
             mock.patch.object(pressure, "_probe_vm_sparse_disks", return_value={}), \
             mock.patch.object(pressure, "_top_rss_processes", return_value=[]), \
             mock.patch.object(pressure, "detect_engine") as engine:
            engine.return_value.fs_health.return_value.df_free_bytes = 4096
            result = pressure.collect_pressure()
        self.assertEqual(result["disk"]["free_structural_bytes"], 4096)
        self.assertEqual(result["actions"][0]["kind"], "psi-memory-stall")

    def mac(self, sysctl: str, vm_stat: str, rc: int = 0) -> dict:
        calls = (subprocess.CompletedProcess([], rc, sysctl), subprocess.CompletedProcess([], 0, vm_stat))
        with mock.patch.object(pressure.subprocess, "run", side_effect=calls):
            return pressure._probe_macos_memory(self.root / "vm")

    def test_mac_pages_estimate_is_independent_of_pressure_or_overlap(self) -> None:
        self.write("vm/swapfile0", "allocated")
        mem = self.mac(
            "hw.memsize: 17179869184\nkern.memorystatus_level: 69\n"
            "kern.memorystatus_vm_pressure_level: 2\nvm.swapusage: total = 1024.00M used = 8.50M free = 1015.50M\n",
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            "Pages free: 65536.\nPages inactive: 131072.\nPages speculative: 32768.\n"
            "Pages purgeable: 65536.\nFile-backed pages: 100000.\n",
        )
        self.assertEqual(mem["status"], "ok")
        self.assertEqual(mem["mem_source"], "vm_stat_free_inactive")
        # vm_stat splits kernel free_count into "Pages free" + "Pages speculative";
        # purgeable and file-backed overlap active/inactive and stay excluded.
        self.assertEqual(mem["mem_avail_bytes"], (65536 + 32768 + 131072) * 16384)
        self.assertEqual(mem["memorystatus_level"], 69)
        self.assertEqual(mem["swap_used_bytes"], 8912896)
        self.assertEqual(pressure.memory_pressure_reasons(mem), ["memory-pressure"])
        mem_no_spec = self.mac(
            "hw.memsize: 17179869184\nkern.memorystatus_level: 69\n"
            "kern.memorystatus_vm_pressure_level: 1\nvm.swapusage: total = 1024.00M used = 8.50M free = 1015.50M\n",
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
            "Pages free: 65536.\nPages inactive: 131072.\n",
        )
        self.assertEqual(mem_no_spec["mem_avail_bytes"], 3 * 1024**3)

    def test_mac_partial_sysctl_does_not_shift_fields_or_invent_ram(self) -> None:
        mem = self.mac("hw.memsize: 17179869184\nkern.memorystatus_level: 69\n", "Pages free: 99.\n", rc=1)
        self.assertEqual(mem["status"], "partial")
        self.assertEqual(mem["mem_total_bytes"], 17179869184)
        for key in ("mem_avail_bytes", "avail_pct", "pressure_level", "swap_on_disk_bytes", "swap_used_bytes"):
            self.assertIsNone(mem[key], key)
        with mock.patch.object(pressure.platform, "system", return_value="Darwin"), \
             mock.patch.object(pressure.subprocess, "run", side_effect=subprocess.TimeoutExpired("probe", 1)):
            self.assertIsNone(pressure.collect_memory()["mem_avail_bytes"])

    def test_pressure_thresholds_and_read_only_probe(self) -> None:
        reasons = pressure.memory_pressure_reasons
        self.assertEqual(reasons(dict(avail_pct=10, psi_mem_avg10=19.99, pressure_level=1, memorystatus_level=20)), [])
        self.assertEqual(reasons(dict(avail_pct=9, psi_mem_avg10=20, pressure_level=4)),
                         ["memory-low", "memory-psi", "memory-pressure"])
        self.assertEqual(reasons(dict(memorystatus_level=19)), ["memory-pressure"])
        with mock.patch.object(pressure, "_probe_vm_sparse_disks") as vm, \
             mock.patch.object(pressure, "_probe_docker") as docker, \
             mock.patch.object(pressure, "_top_rss_processes") as ps:
            mem = pressure.collect_memory()
            self.assertIn(mem["status"], ("ok", "partial", "unavailable"))
            for probe in (vm, docker, ps):
                probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
