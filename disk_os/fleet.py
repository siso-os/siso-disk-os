"""Rebuildable multi-device fleet bootstrapper (Linux systemd + macOS LaunchAgents)."""
from __future__ import annotations

import json
import os
import platform
import shlex
import shutil
import socket
import subprocess
import time
from typing import Any
from xml.sax.saxutils import escape as xml_escape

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
    "vps": "linux-vps",
    "server": "linux-vps",
    "linux-vps": "linux-vps",
}


def _darwin_chrome_code_sign_clone_dir() -> list[str]:
    """Headless Chrome clones its app bundle here per launch and never cleans up after killed runs (PROJECT-KERNELS §9)."""
    if platform.system() != "Darwin":
        return []
    try:
        tmp = subprocess.run(["getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, timeout=2).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return []
    if not tmp.startswith("/"):
        return []
    return [os.path.normpath(os.path.join(tmp, "..", "X", "com.google.Chrome.code_sign_clone"))]


def build_profile_policy(profile: str, home: str) -> dict[str, Any]:
    """Generate a clean, strictly tenant-isolated policy template for any machine role."""
    prof = PROFILE_ALIASES.get(profile.lower())
    if not prof:
        raise ValueError(
            f"unknown profile {profile!r}; expected linux-workstation | mac-server | mac-client | linux-vps"
        )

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
    if prof == "linux-vps":
        return {
            "sacred_paths": base_sacred
            + [
                "/etc",
                "/root",
                "/srv",
                "/var/lib/postgresql",
                "/var/lib/mysql",
                "/var/lib/mariadb",
                "/var/lib/redis",
                "/var/lib/docker/volumes",
                "/var/backups",
            ],
            "cache_paths": [],
            "worktree_roots": [],
            "scratch_roots": [],
            "archive_roots": [],
            "package_stores": [],
            "scan_roots": ["/var/log", "/tmp", home],
            "sqlite_watches": [],
        }
    if prof == "mac-client":
        return {
            "sacred_paths": base_sacred
            + [
                f"{home}/Library/Mobile Documents",
                f"{home}/Library/CloudStorage",
                f"{home}/Library/Messages",
            ],
            "cache_paths": [
                f"{home}/.cache/mini-test",
                f"{home}/Library/Caches/typescript",
                "/tmp/node-compile-cache",
                f"{home}/.npm/_cacache",
            ]
            + _darwin_chrome_code_sign_clone_dir(),
            "worktree_roots": [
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
            "scan_roots": [f"{home}/Projects", f"{home}/.cache", f"{home}/.t3", f"{home}/.npm"]
            + _darwin_chrome_code_sign_clone_dir(),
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
                f"{home}/.npm/_cacache",
            ]
            + _darwin_chrome_code_sign_clone_dir(),
            "worktree_roots": [],
            "scratch_roots": [f"{home}/tmp"],
            "archive_roots": [],
            "package_stores": [
                f"{home}/Library/pnpm/store",
                f"{home}/.local/share/pnpm",
                f"{home}/.npm",
                f"{home}/.cache/uv",
            ],
            "scan_roots": [f"{home}/.cache", f"{home}/Library/Caches", f"{home}/.t3", f"{home}/.npm"]
            + _darwin_chrome_code_sign_clone_dir(),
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
            f"{home}/.npm/_cacache",
        ],
        "worktree_roots": [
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


def _render_systemd_units(bin_path: str, profile: str = "linux-workstation") -> dict[str, str]:
    if profile == "linux-vps":
        # Observe-only default for production servers: zero unattended mutations, <=128M RAM.
        return {
            "siso-disk-heartbeat.service": f"""[Unit]
Description=Hourly observe-only SISO Disk OS heartbeat and pressure telemetry (server safe, <=128M RAM)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=128M
CPUQuota=20%
ExecStart={bin_path} heartbeat --role linux-vps --json
""",
            "siso-disk-heartbeat.timer": """[Unit]
Description=Run observe-only SISO Disk OS server heartbeat hourly

[Timer]
OnCalendar=hourly
RandomizedDelaySec=120
Persistent=true

[Install]
WantedBy=timers.target
""",
        }
    return {
        "siso-disk-scan.service": f"""[Unit]
Description=Hourly fast read-only SISO Disk OS health, region scan & heartbeat (bounded <384M RAM)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=384M
CPUQuota=35%
ExecStart={bin_path} scan --fast --budget 0.45
ExecStart={bin_path} heartbeat --role {profile} --json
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


def _render_launchagents(bin_path: str, home: str, profile: str = "mac-server") -> dict[str, str]:
    log_dir = os.path.join(home, ".local", "state", "siso-disk", "logs")
    launch_dir = os.path.join(home, "Library", "LaunchAgents")
    has_external_scan = os.path.exists(os.path.join(launch_dir, "com.siso.machines-siso-disk-scan.plist"))
    q_bin = shlex.quote(bin_path)
    x_log = xml_escape(log_dir)

    if profile == "mac-server":
        # Route through ssh localhost so macOS Full Disk Access is inherited from sshd (prevents TCC opendir hangs).
        units: dict[str, str] = {}
        scan_cmd = xml_escape(
            f"/usr/bin/nice -n 19 /usr/sbin/taskpolicy -d throttle {q_bin} scan --fast --budget 0.45 && {q_bin} heartbeat --role mac-server --json"
        )
        ap_cmd = xml_escape(
            f"/usr/bin/nice -n 19 /usr/sbin/taskpolicy -d throttle {q_bin} autopilot --apply --min-idle-hours 48 --min-hib-mib 100"
        )
        if not has_external_scan:
            units["com.siso.disk-scan.plist"] = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-scan</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/ssh</string>
    <string>-o</string><string>BatchMode=yes</string>
    <string>-o</string><string>ConnectTimeout=5</string>
    <string>localhost</string>
    <string>{scan_cmd}</string>
  </array>
  <key>StartInterval</key><integer>3600</integer>
  <key>TimeOut</key><integer>900</integer>
  <key>StandardOutPath</key><string>{x_log}/scan.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/scan.err.log</string>
</dict>
</plist>
"""
        units["com.siso.disk-autopilot.plist"] = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-autopilot</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/ssh</string>
    <string>-o</string><string>BatchMode=yes</string>
    <string>-o</string><string>ConnectTimeout=5</string>
    <string>localhost</string>
    <string>{ap_cmd}</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key><integer>4</integer>
    <key>Minute</key><integer>20</integer>
  </dict>
  <key>TimeOut</key><integer>900</integer>
  <key>StandardOutPath</key><string>{x_log}/autopilot.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/autopilot.err.log</string>
</dict>
</plist>
"""
        return units

    # mac-client: Background priority, skip autopilot while on battery, L1-only by default (--max-lanes 0).
    client_scan = xml_escape(f"{q_bin} scan --fast --budget 0.45 && {q_bin} heartbeat --role mac-client --json")
    client_ap = xml_escape(f"pmset -g batt | grep -q 'AC Power' && {q_bin} autopilot --apply --max-lanes 0")
    return {
        "com.siso.disk-scan.plist": f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-scan</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{client_scan}</string>
  </array>
  <key>StartInterval</key><integer>3600</integer>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>15</integer>
  <key>StandardOutPath</key><string>{x_log}/scan.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/scan.err.log</string>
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
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{client_ap}</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key><integer>4</integer>
    <key>Minute</key><integer>20</integer>
  </dict>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>15</integer>
  <key>StandardOutPath</key><string>{x_log}/autopilot.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/autopilot.err.log</string>
</dict>
</plist>
""",
    }


def install_agent(
    profile: str,
    home_dir: str | None = None,
    install_root: str | None = None,
    enable_schedulers: bool = True,
    stage_only: bool = False,
    overwrite_policy: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """One-command rebuildable installer for Linux workstations, Mac servers, client Macs, and Linux VPSes."""
    prof = PROFILE_ALIASES.get(profile.lower())
    if not prof:
        raise ValueError(
            f"unknown profile {profile!r}; expected linux-workstation | mac-server | mac-client | linux-vps"
        )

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
        sched_dir = (
            os.path.join(state_dir, "staged-units")
            if stage_only
            else os.path.join(home, "Library", "LaunchAgents")
        )
        units = _render_launchagents(bin_path, home, profile=prof)
    else:
        sched_dir = (
            os.path.join(state_dir, "staged-units")
            if stage_only
            else os.path.join(home, ".config", "systemd", "user")
        )
        units = _render_systemd_units(bin_path, profile=prof)

    if stage_only:
        enable_schedulers = False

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

    # P2-stage-only fix: On --stage-only, do NOT overwrite live ~/.local/share/siso-disk or repoint ~/.local/bin!
    helper_status = "skipped-stage-only"
    if not stage_only:
        if os.path.realpath(pkg_root) != os.path.realpath(stable_root):
            os.makedirs(stable_root, exist_ok=True)
            for sub in ("bin", "disk_os", "native", "hooks", "ops"):
                src_sub = os.path.join(pkg_root, sub)
                dst_sub = os.path.join(stable_root, sub)
                if os.path.isdir(src_sub):
                    tmp_sub = f"{dst_sub}.new.{os.getpid()}"
                    if os.path.exists(tmp_sub):
                        shutil.rmtree(tmp_sub)
                    shutil.copytree(
                        src_sub,
                        tmp_sub,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "siso_fs_helper", ".wrangler"),
                    )
                    old_sub = f"{dst_sub}.old.{os.getpid()}"
                    if os.path.exists(dst_sub):
                        os.rename(dst_sub, old_sub)
                    os.rename(tmp_sub, dst_sub)
                    if os.path.exists(old_sub):
                        shutil.rmtree(old_sub, ignore_errors=True)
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
