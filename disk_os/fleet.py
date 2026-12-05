"""Rebuildable multi-device fleet bootstrapper (Linux systemd + macOS LaunchAgents)."""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import time
from typing import Any

from disk_os.btrfs import detect_engine

PROFILE_ALIASES = {
    "laptop": "linux-workstation",
    "omarchy-laptop": "linux-workstation",
    "linux": "linux-workstation",
    "linux-workstation": "linux-workstation",
    "mini": "mac-server",
    "mac-mini": "mac-server",
    "mac-server": "mac-server",
    "client": "mac-client",
    "mac-client": "mac-client",
}


def build_profile_policy(profile: str, home: str) -> dict[str, Any]:
    """Generate a clean, strictly tenant-isolated policy template for any machine role."""
    prof = PROFILE_ALIASES.get(profile.lower())
    if not prof:
        raise ValueError(f"unknown profile {profile!r}; expected linux-workstation | mac-server | mac-client")

    base_sacred = [
        f"{home}/.ssh",
        f"{home}/.aws",
        f"{home}/.gnupg",
        f"{home}/.claude",
        f"{home}/.codex",
        f"{home}/.t3/userdata",
        f"{home}/Documents",
        f"{home}/Desktop",
        f"{home}/Pictures",
    ]
    if prof == "mac-client":
        return {
            "sacred_paths": base_sacred,
            "cache_paths": [
                f"{home}/.cache/mini-test",
                f"{home}/Library/Caches/typescript",
                "/tmp/node-compile-cache",
            ],
            "worktree_roots": [
                f"{home}/.t3/worktrees",
                f"{home}/Projects",
            ],
            "scratch_roots": [f"{home}/tmp"],
            "archive_roots": [],
            "package_stores": [
                f"{home}/Library/pnpm/store",
                f"{home}/.local/share/pnpm",
                f"{home}/.npm",
                f"{home}/.cache/uv",
            ],
            "scan_roots": [f"{home}/Projects", f"{home}/.cache", f"{home}/.t3"],
            "sqlite_watches": [
                f"{home}/.t3/userdata/statev2.sqlite",
                f"{home}/.codex/thread_history_1.sqlite",
            ],
        }
    if prof == "mac-server":
        return {
            "sacred_paths": base_sacred + [f"{home}/Library/Keychains"],
            "cache_paths": [
                f"{home}/.cache/mini-test",
                f"{home}/.cache/ci-pretest",
                f"{home}/tmp/node-compile-cache",
            ],
            "worktree_roots": [
                f"{home}/.t3/worktrees",
            ],
            "scratch_roots": [f"{home}/tmp"],
            "archive_roots": [],
            "package_stores": [
                f"{home}/Library/pnpm/store",
                f"{home}/.local/share/pnpm",
                f"{home}/.npm",
                f"{home}/.cache/uv",
            ],
            "scan_roots": [f"{home}/.cache", f"{home}/Library/Caches", f"{home}/.t3"],
            "sqlite_watches": [
                f"{home}/.t3/userdata/statev2.sqlite",
                f"{home}/.codex/thread_history_1.sqlite",
            ],
        }
    uid = os.getuid()
    return {
        "sacred_paths": base_sacred,
        "cache_paths": [
            f"{home}/.cache/mini-test",
            f"{home}/.cache/ci-pretest",
            "/tmp/node-compile-cache",
            f"/tmp/tsx-{uid}",
        ],
        "worktree_roots": [
            f"{home}/.t3/worktrees",
            f"{home}/Projects",
        ],
        "scratch_roots": [],
        "archive_roots": [],
        "package_stores": [
            f"{home}/.local/share/pnpm",
            f"{home}/.npm",
            f"{home}/.cache/uv",
            f"{home}/.cargo",
        ],
        "scan_roots": [f"{home}/Projects", f"{home}/.cache", f"{home}/.t3", f"{home}/.local/share"],
        "sqlite_watches": [
            f"{home}/.t3/userdata/statev2.sqlite",
            f"{home}/.codex/thread_history_1.sqlite",
        ],
    }


def _compile_native_helper(install_root: str) -> str:
    """Compile C11 helper into ~/.cache/siso-disk/bin (never pollutes git checkout, P2-12)."""
    if platform.system() != "Linux":
        return "skipped-non-linux"
    try:
        from disk_os.fs_ops import ensure_fs_helper
        return ensure_fs_helper()
    except Exception as exc:
        return f"compile-skipped:{exc}"


def _render_systemd_units(bin_path: str) -> dict[str, str]:
    return {
        "siso-disk-scan.service": f"""[Unit]
Description=Hourly fast read-only SISO Disk OS health & region scan (bounded <384M RAM)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=384M
CPUQuota=35%
ExecStart={bin_path} scan --fast --budget 0.45
""",
        "siso-disk-scan.timer": """[Unit]
Description=Run fast SISO Disk OS scan hourly

[Timer]
OnCalendar=hourly
RandomizedDelaySec=180
Persistent=true

[Install]
WantedBy=timers.target
""",
        "siso-disk-scan-full.service": f"""[Unit]
Description=6-hourly incremental SISO Disk OS worktree index scan (mtime-cached, bounded <512M)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=512M
CPUQuota=40%
ExecStart={bin_path} scan --budget 1.5
""",
        "siso-disk-scan-full.timer": """[Unit]
Description=Run incremental SISO Disk OS worktree scan every 6 hours

[Timer]
OnCalendar=00/6:15:00
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
""",
        "siso-disk-autopilot.service": f"""[Unit]
Description=Daily autonomous fail-closed SISO Disk OS cleanup (L1 caches, >48h L1.5 hibernate, expired L2 purge)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=512M
CPUQuota=40%
ExecStart={bin_path} autopilot --apply --min-idle-hours 48 --min-hib-mib 100
""",
        "siso-disk-autopilot.timer": """[Unit]
Description=Run autonomous SISO Disk OS cleanup daily

[Timer]
OnCalendar=04:20:00
RandomizedDelaySec=600
Persistent=true

[Install]
WantedBy=timers.target
""",
        "siso-disk-reconcile.service": f"""[Unit]
Description=Daily SISO Disk OS crash-intent reconcile and read-only health check

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=256M
ExecStart={bin_path} reconcile --json
ExecStart={bin_path} doctor
""",
        "siso-disk-reconcile.timer": """[Unit]
Description=Run SISO Disk OS crash-intent reconcile daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
""",
    }


def _render_launchagents(bin_path: str, home: str) -> dict[str, str]:
    log_dir = os.path.join(home, ".local", "state", "siso-disk", "logs")
    return {
        "com.siso.disk-scan.plist": f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-scan</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin_path}</string>
    <string>scan</string>
    <string>--fast</string>
    <string>--budget</string>
    <string>0.45</string>
  </array>
  <key>StartInterval</key><integer>3600</integer>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>15</integer>
  <key>StandardOutPath</key><string>{log_dir}/scan.out.log</string>
  <key>StandardErrorPath</key><string>{log_dir}/scan.err.log</string>
</dict>
</plist>
""",
        "com.siso.disk-autopilot.plist": f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-autopilot</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin_path}</string>
    <string>autopilot</string>
    <string>--apply</string>
    <string>--min-idle-hours</string>
    <string>48</string>
    <string>--min-hib-mib</string>
    <string>100</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key><integer>4</integer>
    <key>Minute</key><integer>20</integer>
  </dict>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>15</integer>
  <key>StandardOutPath</key><string>{log_dir}/autopilot.out.log</string>
  <key>StandardErrorPath</key><string>{log_dir}/autopilot.err.log</string>
</dict>
</plist>
""",
    }


def install_agent(
    profile: str,
    home_dir: str | None = None,
    install_root: str | None = None,
    enable_schedulers: bool = True,
    overwrite_policy: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """One-command rebuildable installer for Linux workstations, Mac servers, and client Macs."""
    prof = PROFILE_ALIASES.get(profile.lower())
    if not prof:
        raise ValueError(f"unknown profile {profile!r}; expected linux-workstation | mac-server | mac-client")

    home = os.path.expanduser(home_dir or "~")
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # P1-7: Always copy immutable runtime code into ~/.local/share/siso-disk so timers never run from a mutable worktree!
    stable_root = install_root or os.path.join(home, ".local", "share", "siso-disk")
    bin_path = os.path.join(home, ".local", "bin", "siso-disk")
    policy_path = os.path.join(home, ".config", "siso-disk", "policy.json")
    state_dir = os.path.join(home, ".local", "state", "siso-disk")
    log_dir = os.path.join(state_dir, "logs")

    os_name = platform.system()
    if os_name == "Darwin":
        sched_dir = os.path.join(home, "Library", "LaunchAgents")
        units = _render_launchagents(bin_path, home)
    else:
        sched_dir = os.path.join(home, ".config", "systemd", "user")
        units = _render_systemd_units(bin_path)

    planned_files = [os.path.join(sched_dir, name) for name in sorted(units)]
    if overwrite_policy or not os.path.exists(policy_path):
        planned_files.append(policy_path)

    if dry_run:
        return {
            "dry_run": True,
            "profile": prof,
            "os": os_name,
            "engine": detect_engine("/").fs_health("/").engine,
            "install_root": stable_root,
            "bin_path": bin_path,
            "policy_path": policy_path,
            "planned_files": planned_files,
        }

    os.makedirs(os.path.dirname(bin_path), exist_ok=True)
    os.makedirs(os.path.dirname(policy_path), exist_ok=True)
    os.makedirs(log_dir, mode=0o700, exist_ok=True)
    os.makedirs(sched_dir, exist_ok=True)

    # Copy code into stable_root if invoked from a git checkout/worktree.
    if os.path.realpath(pkg_root) != os.path.realpath(stable_root):
        os.makedirs(stable_root, exist_ok=True)
        for sub in ("bin", "disk_os", "native", "hooks", "ops"):
            src_sub = os.path.join(pkg_root, sub)
            dst_sub = os.path.join(stable_root, sub)
            if os.path.isdir(src_sub):
                if os.path.exists(dst_sub):
                    shutil.rmtree(dst_sub)
                shutil.copytree(
                    src_sub,
                    dst_sub,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "siso_fs_helper", ".wrangler"),
                )
        for doc in ("AGENTS.md", "INVARIANTS.md", "STATE.md", "ITERATION-PLAYBOOK.md", "ARCHITECTURE.md", "LICENSE", "README.md"):
            src_doc = os.path.join(pkg_root, doc)
            if os.path.isfile(src_doc):
                shutil.copy2(src_doc, os.path.join(stable_root, doc))

    helper_status = _compile_native_helper(stable_root)
    src_bin = os.path.join(stable_root, "bin", "siso-disk")
    if os.path.isfile(src_bin):
        os.chmod(src_bin, 0o755)
        hook_bin = os.path.join(stable_root, "hooks", "siso-disk-lease-hook")
        if os.path.isfile(hook_bin):
            os.chmod(hook_bin, 0o755)
        tmp_link = f"{bin_path}.tmp.{os.getpid()}"
        if os.path.lexists(tmp_link):
            os.unlink(tmp_link)
        os.symlink(src_bin, tmp_link)
        os.replace(tmp_link, bin_path)

    policy_written = False
    if overwrite_policy or not os.path.exists(policy_path):
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump(build_profile_policy(prof, home), fh, indent=2)
            fh.write("\n")
        policy_written = True

    written_units: list[str] = []
    for name, content in units.items():
        up = os.path.join(sched_dir, name)
        with open(up, "w", encoding="utf-8") as fh:
            fh.write(content)
        written_units.append(up)

    activated: list[str] = []
    if enable_schedulers:
        if os_name == "Darwin":
            uid = os.getuid()
            for name in units:
                up = os.path.join(sched_dir, name)
                subprocess.run(["launchctl", "bootout", f"gui/{uid}", up], capture_output=True)
                proc = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", up], capture_output=True, text=True)
                if proc.returncode == 0:
                    activated.append(name)
        elif shutil.which("systemctl"):
            subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
            for name in units:
                if name.endswith(".timer"):
                    proc = subprocess.run(
                        ["systemctl", "--user", "enable", "--now", name],
                        capture_output=True,
                        text=True,
                    )
                    if proc.returncode == 0:
                        activated.append(name)

    health = detect_engine("/").fs_health("/")
    machine_meta = {
        "hostname": socket.gethostname(),
        "profile": prof,
        "os": os_name,
        "engine": health.engine,
        "installed_at": int(time.time()),
        "bin_path": bin_path,
        "policy_path": policy_path,
        "helper_status": helper_status,
        "units": written_units,
        "activated": activated,
    }
    with open(os.path.join(state_dir, "machine.json"), "w", encoding="utf-8") as fh:
        json.dump(machine_meta, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return machine_meta
