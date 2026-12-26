"""Rebuildable multi-device fleet bootstrapper (Linux systemd + macOS LaunchAgents)."""
from __future__ import annotations

from collections import Counter
from functools import partial
from html import escape
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import socket
import subprocess
import time
from typing import Any, Iterable

from disk_os import house
from disk_os.btrfs import detect_engine

xml_escape = partial(escape, quote=False)
LOCAL_ONLY = "mac-client-local-only"
PROFILE_ALIASES = {
    LOCAL_ONLY: LOCAL_ONLY,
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


def _darwin_user_temp_dirs() -> list[str]:
    if platform.system() != "Darwin":
        return []
    out: list[str] = []
    for cand in (os.environ.get("TMPDIR", "").rstrip("/"),):
        if cand and "/var/folders/" in cand and os.path.isdir(cand):
            out.append(cand)
    if not out:
        try:
            tmp = subprocess.run(["getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, timeout=2).stdout.strip().rstrip("/")
            if tmp.startswith("/") and os.path.isdir(tmp):
                out.append(tmp)
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def _common_tmp_classes(uid: int) -> dict[str, list[str]]:
    return {
        "cache": ["node-compile-cache", f"tsx-{uid}", "jiti", "v8-compile-cache-*", "biome-*", "vitest-cache-*"],
        "spool": ["*.log", "quiet-pass-*.log", "sh-thd-*", "*-web-spool", "*-spool"],
        "ephemeral_harness": ["playwright_chromiumdev_profile-", "puppeteer_dev_chrome_profile-"],
        "fixture": ["tmp.", "audit-", "vitest-", "playwright-", "bwrap-", "ci-run-"],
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


# Only explicitly managed workspaces get a lifecycle. Client and unknown workspaces stay L0.
MANAGED_WORKSPACES = frozenset({"SISO_Workspace", *house.HOUSE.get("workspaces", ())})
# Lane names that are a repo's primary checkout (L0, read-only dedupe source).
PRIMARY_LANE_NAMES = ("main", "live", "master", "trunk", "prod", "production", "release", "lander", "read-trunk")
GUARD_FLOOR_GIB = {LOCAL_ONLY: 20.0, "mac-server": 30.0, "mac-client": 20.0, "linux-workstation": 40.0, "linux-vps": 23.0}


STATES = ("healthy", "watch", "constrained", "hold", "emergency")
# Percent of the configured disk floor. Escalate immediately, relax five points above each boundary.
THRESHOLDS = (140, 115, 100, 50)


def pressure_state(free: int | None, floor: int, previous: str = "") -> str:
    if free is None:
        return "hold"
    prior = STATES.index(previous) if previous in STATES else 0
    return STATES[sum(free * 100 < floor * (bound + (5 if prior > i else 0))
                      for i, bound in enumerate(THRESHOLDS))]


def previous_state(path: str) -> str:
    try:
        data = json.loads(Path(path).read_text())
        if data.get("v") == 2:
            return STATES[data["state"]]
        return data["disk"]["state"]
    except (ValueError, OSError, TypeError, AttributeError, IndexError, KeyError):
        return ""


def installed_profile() -> str:
    """Use the installer's role for ad hoc reads too, including client Macs and observe-only servers."""
    selected = None
    for state in (os.environ.get("XDG_STATE_HOME"), os.path.expanduser("~/.local/state")):
        if state:
            try:
                with open(os.path.join(state, "siso-disk", "machine.json"), encoding="utf-8") as fh:
                    role = json.load(fh).get("profile")
                if isinstance(role, str) and role in GUARD_FLOOR_GIB:
                    if role == LOCAL_ONLY:
                        return role
                    selected = selected or role
            except (OSError, ValueError, AttributeError):
                continue
    return selected or ("mac-server" if platform.system() == "Darwin" else "linux-workstation")


def external_scan(home: str) -> bool:
    label = "com.siso.machines-siso-disk-scan"
    if not os.path.isfile(os.path.join(home, "Library", "LaunchAgents", f"{label}.plist")):
        return False
    if platform.system() != "Darwin":
        return True
    try:
        res = subprocess.run(
            ["launchctl", "print-disabled", f"gui/{os.getuid()}"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    for line in res.stdout.splitlines():
        if f'"{label}"' in line and ("disabled" in line or "=> true" in line):
            return False
    return True


def workspace_layout(home: str) -> dict[str, Any]:
    """Lane lifecycle for the estate's workspace convention, discovered from disk (iss_4c0fc04bd0).

    `~/<Name>_Workspace/worktrees/<repo>/<lane>` and `~/<Name>_Workspace/_data/worktrees/<repo>/<lane>` are lanes:
    each repo's `main`/`live` checkout is sacred (L0, read-only source for dedupe), sibling lanes get the worktree
    lifecycle and one dedupe group per repo, `_data/scratch` children are agent sessions (INV-15), and every
    workspace is searched for git temp-pack garbage (INV-17). A whole workspace is never declared sacred here.
    """
    out: dict[str, Any] = {
        "worktree_roots": [], "sacred_paths": [], "ephemeral_roots": [], "scratch_roots": [],
        "dedupe_groups": [], "git_garbage_roots": [], "rescue_object_stores": [],
    }
    try:
        names = sorted(os.listdir(home))
    except OSError:
        return out
    for name in names:
        ws = os.path.join(home, name)
        if not name.endswith("_Workspace") or not os.path.isdir(ws) or os.path.islink(ws):
            continue
        if name not in MANAGED_WORKSPACES:
            out["sacred_paths"].append(ws)
            continue
        has_lanes = False
        for wt_root in (os.path.join(ws, "worktrees"), os.path.join(ws, "_data", "worktrees")):
            if not os.path.isdir(wt_root):
                continue
            out["worktree_roots"].append(wt_root)
            for repo in sorted(os.listdir(wt_root)):
                repo_dir = os.path.join(wt_root, repo)
                if not os.path.isdir(repo_dir) or os.path.islink(repo_dir):
                    continue
                if os.path.exists(os.path.join(repo_dir, ".git")):
                    out["sacred_paths"].append(repo_dir)  # a standalone repo, not a lane folder
                    continue
                lanes = [
                    d for d in os.listdir(repo_dir)
                    if os.path.exists(os.path.join(repo_dir, d, ".git")) and not d.startswith(".")
                ]
                if not lanes:
                    continue
                has_lanes = True
                for primary in PRIMARY_LANE_NAMES:
                    if primary in lanes:
                        out["sacred_paths"].append(os.path.join(repo_dir, primary))
                        # The primary lane's object store proves a /tmp blob is already saved (INV-25).
                        out["rescue_object_stores"].append(os.path.join(repo_dir, primary))
                if len(lanes) >= 2:
                    ws_tag = name[: -len("_Workspace")].lower()
                    out["dedupe_groups"].append(
                        {"name": f"{ws_tag}-{repo}", "members": [os.path.join(repo_dir, "*")], "dirs": ["node_modules"]}
                    )
        scratch = os.path.join(ws, "_data", "scratch")
        if has_lanes and os.path.isdir(scratch):
            out["ephemeral_roots"].append(scratch)
            out["scratch_roots"].append(scratch)
        if has_lanes:
            out["git_garbage_roots"].append(ws)
    projects = os.path.join(home, "Projects")
    if os.path.isdir(projects):
        out["git_garbage_roots"].append(projects)
        try:
            for pname in sorted(os.listdir(projects)):
                pdir = os.path.join(projects, pname)
                if not os.path.islink(pdir) and os.path.isdir(os.path.join(pdir, ".git")):
                    out["rescue_object_stores"].append(pdir)
        except OSError:
            pass
    siso_ws = os.path.join(home, "SISO_Workspace")
    if os.path.isdir(siso_ws) and not os.path.islink(siso_ws):
        out["tmp_rescue_house"] = siso_ws
    return out


def _with_layout(policy: dict[str, Any], home: str) -> dict[str, Any]:
    lay = workspace_layout(home)
    for key in ("worktree_roots", "sacred_paths", "ephemeral_roots", "scratch_roots", "git_garbage_roots", "rescue_object_stores"):
        policy[key] = list(dict.fromkeys(list(policy.get(key, [])) + lay[key]))
    if lay.get("tmp_rescue_house") and "tmp_rescue_house" not in policy:
        policy["tmp_rescue_house"] = lay["tmp_rescue_house"]
    policy["dedupe_groups"] = list(policy.get("dedupe_groups", [])) + lay["dedupe_groups"]
    return policy


def merge_policy(existing: dict[str, Any], template: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Add what the template knows that the machine policy lacks. Never removes or narrows anything:
    a sacred path stays sacred until a person edits it out."""
    merged = dict(existing)
    added: list[str] = []
    for key, val in template.items():
        # A bare workspace discovery adds lanes. A profile merge must honor opt-outs.
        discovery = key == "worktree_roots" and "rescue_object_stores" in template and "scan_roots" not in template
        if existing.get(key) == [] and not discovery:
            continue
        if isinstance(val, list) and key != "dedupe_groups":
            cur = list(merged.get(key, []))
            norm = {os.path.normpath(os.path.expanduser(str(x))) if isinstance(x, str) else repr(x) for x in cur}
            for item in val:
                k = os.path.normpath(os.path.expanduser(item)) if isinstance(item, str) else repr(item)
                # Don't shadow deliberate narrow sacred paths (e.g. ~/.claude/.credentials.json) with a broad parent (~/.claude).
                if key == "sacred_paths" and isinstance(item, str) and any(n.startswith(k + os.sep) for n in norm):
                    continue
                if k not in norm:
                    cur.append(item)
                    norm.add(k)
                    added.append(f"{key}+={item}")
            merged[key] = cur
        elif isinstance(val, dict) and isinstance(merged.get(key), dict):
            sub = dict(merged[key])
            for sk, sv in val.items():
                if sub.get(sk) == []:
                    continue
                if isinstance(sv, list):
                    scur = list(sub.get(sk, [])) if isinstance(sub.get(sk), list) else []
                    seen = set(scur)
                    for item in sv:
                        if item not in seen:
                            scur.append(item)
                            seen.add(item)
                            added.append(f"{key}.{sk}+={item}")
                    sub[sk] = scur
                elif sk not in sub:
                    sub[sk] = sv
                    added.append(f"{key}.{sk}=new")
            merged[key] = sub
        elif key not in merged:
            merged[key] = val
            added.append(f"{key}=new")
    if existing.get("dedupe_groups") == []:
        return merged, added
    have = {g.get("name") for g in merged.get("dedupe_groups", []) if isinstance(g, dict)}
    groups = list(merged.get("dedupe_groups", []))
    for g in template.get("dedupe_groups", []):
        if g.get("name") not in have:
            groups.append(g)
            added.append(f"dedupe_groups+={g.get('name')}")
    merged["dedupe_groups"] = groups
    return merged, added


def build_profile_policy(profile: str, home: str) -> dict[str, Any]:
    """Generate the policy for a machine role, plus the lane layout discovered under its workspaces."""
    prof = PROFILE_ALIASES.get(profile.lower())
    if prof and prof != "linux-vps":
        policy, _ = merge_policy(_build_profile_policy(prof, home), house.policy(prof, home))
        return _with_layout(policy, home)
    return _build_profile_policy(profile, home)


def _build_profile_policy(profile: str, home: str) -> dict[str, Any]:
    """Generate a clean, strictly tenant-isolated policy template for any machine role."""
    prof = PROFILE_ALIASES.get(profile.lower())
    if not prof:
        raise ValueError(
            f"unknown profile {profile!r}; expected linux-workstation | mac-server | mac-client | mac-client-local-only | linux-vps"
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
    if prof in ("mac-client", LOCAL_ONLY):
        return {
            **({"profile": LOCAL_ONLY, "tenant": "local"} if prof == LOCAL_ONLY else {}),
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
            "tmp_roots": ["/tmp", *_darwin_user_temp_dirs(), "/var/tmp"],
            "tmp_pressure_pct": 70.0,
            "tmp_classes": _common_tmp_classes(os.getuid()),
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
            "tmp_roots": ["/tmp", *_darwin_user_temp_dirs(), "/var/tmp"],
            "tmp_pressure_pct": 70.0,
            "tmp_classes": _common_tmp_classes(os.getuid()),
            "native_prunes": [
                ["/usr/bin/env", "HOMEBREW_NO_AUTO_UPDATE=1", b, "cleanup", "--prune=30"]
                for b in ("/opt/homebrew/bin/brew",)
                if os.path.exists(b)
            ],
        }
    uid = os.getuid()
    return {
        "sacred_paths": base_sacred,
        "cache_paths": [
            f"{home}/.cache/mini-test",
            f"{home}/.cache/ci-pretest",
            f"{home}/.cache/go-build",
            "/tmp/node-compile-cache",
            f"/tmp/tsx-{uid}",
            f"{home}/.npm/_cacache",
        ],
        # ~/Projects holds primary clones (L0 when they own a real .git dir); lanes live under the workspaces.
        "primary_repo_roots": [f"{home}/Projects"],
        # A client's workspace stays whole-L0 through workspace_layout; a root in house.json only makes its lanes
        # observable.
        "worktree_roots": [],
        "git_garbage_roots": [f"{home}/Projects"],
        "rescue_object_stores": [],
        "tmp_roots": ["/tmp", "/dev/shm", "/var/tmp"] if prof.startswith("linux") else ["/tmp", "/var/tmp"],
        "tmp_pressure_pct": 70.0,
        "tmp_classes": _common_tmp_classes(uid),
        "l2_quarantine_idle_days": 5.0,
        "scratch_idle_days": 3.0,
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
        "siso-disk-fingerprint.service": f"""[Service]
Type=oneshot
Nice=19
MemoryMax=192M
CPUQuota=35%
ExecStart={bin_path} fingerprint --json
""",
        "siso-disk-fingerprint.timer": """[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
AccuracySec=5s
[Install]
WantedBy=timers.target
""",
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
Description=6-hourly autonomous fail-closed SISO Disk OS cleanup (L1 caches, >24h L1.5 hibernate, scratch/tmp, L2 quarantine & expired purge)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=512M
CPUQuota=40%
ExecStart={bin_path} autopilot --apply --min-idle-hours 24 --min-hib-mib 50 --max-lanes 40
""",
        "siso-disk-autopilot.timer": """[Unit]
Description=Run autonomous SISO Disk OS cleanup daily

[Timer]
OnCalendar=*-*-* 04:20:00
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
""",
        "siso-disk-guard.service": f"""[Unit]
Description=15-minute SISO Disk OS guard (escalated autopilot below the disk floor, tmp-only sweep under tmpfs pressure)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
MemoryMax=512M
CPUQuota=40%
ExecStart=-{bin_path} fleet --notify-below 15
ExecStart={bin_path} guard --apply --floor {GUARD_FLOOR_GIB.get(profile, 25.0):g}
""",
        "siso-disk-guard.timer": """[Unit]
Description=Run the SISO Disk OS floor and tmpfs guard every 15 minutes

[Timer]
OnCalendar=*:0/15
RandomizedDelaySec=60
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
    has_external_scan = external_scan(home)
    q_bin = shlex.quote(bin_path)
    x_log = xml_escape(log_dir)
    growth = {"com.siso.disk-fingerprint.plist": f"""<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.siso.disk-fingerprint</string>
  <key>ProgramArguments</key><array><string>{xml_escape(bin_path)}</string><string>fingerprint</string></array>
  <key>StartInterval</key><integer>300</integer>
  <key>TimeOut</key><integer>300</integer>
  <key>ProcessType</key><string>Standard</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
</dict></plist>
"""}

    if profile == "mac-server":
        # Route through ssh localhost so macOS Full Disk Access is inherited from sshd (prevents TCC opendir hangs);
        # if localhost sshd/keys are absent (ssh exit 255), fall back to direct execution instead of silently failing.
        units: dict[str, str] = growth
        raw_scan = f"/usr/bin/nice -n 19 /usr/sbin/taskpolicy -d throttle {q_bin} scan --fast --budget 0.45 && {q_bin} heartbeat --role mac-server --json"
        raw_ap = f"/usr/bin/nice -n 19 /usr/sbin/taskpolicy -d throttle {q_bin} autopilot --apply --min-idle-hours 48 --min-hib-mib 100"
        # Not `nice -n 19`: on 24 Dec twenty agents kept every processor busy, and a clean-up got 88 s of them in 102 minutes.
        raw_guard = f"/usr/bin/nice -n 5 /usr/sbin/taskpolicy -d throttle {q_bin} guard --apply --floor {GUARD_FLOOR_GIB['mac-server']:g}"

        def _ssh_or_local(cmd_str: str) -> str:
            return xml_escape(
                f"/usr/bin/ssh -o BatchMode=yes -o ConnectTimeout=5 localhost {shlex.quote(cmd_str)}; "
                f"rc=$?; [ \"$rc\" -eq 255 ] && exec /bin/sh -c {shlex.quote(cmd_str)}; exit $rc"
            )

        scan_cmd = _ssh_or_local(raw_scan)
        ap_cmd = _ssh_or_local(raw_ap)
        guard_cmd = _ssh_or_local(raw_guard)
        units["com.siso.disk-guard.plist"] = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-guard</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{guard_cmd}</string>
  </array>
  <key>StartInterval</key><integer>900</integer>
  <key>TimeOut</key><integer>1800</integer>
  <key>StandardOutPath</key><string>{x_log}/guard.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/guard.err.log</string>
</dict>
</plist>
"""
        if not has_external_scan:
            units["com.siso.disk-scan.plist"] = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-scan</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{scan_cmd}</string>
  </array>
  <key>StartInterval</key><integer>3600</integer>
  <key>TimeOut</key><integer>600</integer>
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
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{ap_cmd}</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key><integer>4</integer>
    <key>Minute</key><integer>20</integer>
  </dict>
  <key>TimeOut</key><integer>3600</integer>
  <key>StandardOutPath</key><string>{x_log}/autopilot.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/autopilot.err.log</string>
</dict>
</plist>
"""
        return units

    # mac-client: Standard ProcessType with Nice=10 + LowPriorityIO so background VM load never starves Disk OS;
    # skip autopilot while on battery, L1-only by default (--max-lanes 0).
    numeric = " --strict-numeric" if profile == LOCAL_ONLY else ""
    client_scan = xml_escape(f"{q_bin} scan --fast --budget 0.45 && {q_bin} heartbeat --role {profile}{numeric} --json")
    client_ap = xml_escape(f"pmset -g batt | grep -q 'AC Power' && {q_bin} autopilot --apply --max-lanes 0")
    client_guard = xml_escape(f"{q_bin} guard --apply --floor {GUARD_FLOOR_GIB.get(profile, 20.0):g}")
    return {
        **growth,
        "com.siso.disk-guard.plist": f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.siso.disk-guard</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{client_guard}</string>
  </array>
  <key>StartInterval</key><integer>900</integer>
  <key>TimeOut</key><integer>1800</integer>
  <key>ProcessType</key><string>Standard</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>StandardOutPath</key><string>{x_log}/guard.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/guard.err.log</string>
</dict>
</plist>
""",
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
  <key>TimeOut</key><integer>600</integer>
  <key>ProcessType</key><string>Standard</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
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
  <key>TimeOut</key><integer>3600</integer>
  <key>ProcessType</key><string>Standard</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>StandardOutPath</key><string>{x_log}/autopilot.out.log</string>
  <key>StandardErrorPath</key><string>{x_log}/autopilot.err.log</string>
</dict>
</plist>
""",
    }


def _write_units(units: dict[str, str], sched_dir: str) -> tuple[list[str], list[str]]:
    """Write every unit atomically; return (all paths, names whose content changed)."""
    os.makedirs(sched_dir, mode=0o700, exist_ok=True)
    written: list[str] = []
    changed: list[str] = []
    for name, content in sorted(units.items()):
        up = os.path.join(sched_dir, name)
        try:
            with open(up, "r", encoding="utf-8") as fh:
                same = fh.read() == content
        except OSError:
            same = False
        if not same:
            tmp = f"{up}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp, up)
            changed.append(name)
        written.append(up)
    return written, changed


def _scheduler_enabled(name: str, os_name: str) -> bool:
    """Only positive evidence authorizes a refresh. Services follow their timer."""
    def probe(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(args, capture_output=True, text=True, timeout=3)

    try:
        if os_name == "Darwin":
            label = name.removesuffix(".plist")
            states = probe("launchctl", "print-disabled", f"gui/{os.getuid()}")
            if states.returncode or any(f'"{label}"' in line and ("disabled" in line or "=> true" in line)
                                        for line in states.stdout.splitlines()):
                return False
            return probe("launchctl", "list", label).returncode == 0
        timer = name.removesuffix(".service") + ".timer" if name.endswith(".service") else name
        result = probe("systemctl", "--user", "is-enabled", timer)
        return result.returncode == 0 and result.stdout.strip() in ("enabled", "enabled-runtime")
    except (OSError, subprocess.SubprocessError):
        return False


def _activate(units: list[str], sched_dir: str, os_name: str, restart: frozenset[str] | set[str] = frozenset(),
              *, refresh_only: bool = False) -> list[str]:
    """Load the units; timers in `restart` restart so a changed cadence (e.g. the 15-minute guard) applies now. The others keep
    their time: a Mac starts counting again when a job is loaded, so on a day with an update every hour the hourly one never ran."""
    activated: list[str] = []
    if os_name == "Darwin":
        uid = os.getuid()
        for name in units:
            up = os.path.join(sched_dir, name)
            try:
                if refresh_only and not _scheduler_enabled(name, os_name):
                    continue
                if name not in restart and subprocess.run(
                    ["launchctl", "print", f"gui/{uid}/{name.removesuffix('.plist')}"],
                    capture_output=True,
                    timeout=30,
                ).returncode == 0:
                    activated.append(name)
                    continue
                stopped = subprocess.run(["launchctl", "bootout", f"gui/{uid}", up], capture_output=True, timeout=30)
                if refresh_only and stopped.returncode:
                    continue
                proc = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", up], capture_output=True, text=True, timeout=30)
                if proc.returncode == 0:
                    activated.append(name)
            except (OSError, subprocess.TimeoutExpired):
                continue
    elif shutil.which("systemctl"):
        if refresh_only:
            units = [name for name in units if _scheduler_enabled(name, os_name)]
            if not units:
                return activated
        try:
            if subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, timeout=30).returncode:
                return activated
        except (OSError, subprocess.TimeoutExpired):
            return activated
        for name in units:
            if not name.endswith(".timer"):
                continue
            try:
                if refresh_only:
                    proc = subprocess.run(["systemctl", "--user", "try-restart", name], capture_output=True, timeout=30)
                else:
                    proc = subprocess.run(["systemctl", "--user", "enable", "--now", name], capture_output=True, text=True, timeout=30)
                if not refresh_only and name in restart:
                    proc = subprocess.run(["systemctl", "--user", "restart", name], capture_output=True, text=True, timeout=30)
                if proc.returncode == 0:
                    activated.append(name)
            except (OSError, subprocess.TimeoutExpired):
                continue
    return activated


def _refresh_units(
    units: dict[str, str], sched_dir: str, os_name: str, prof: str, state_dir: str, enable: bool, dry_run: bool
) -> dict[str, Any]:
    # In particular, never replace a systemd mask (a link to /dev/null).
    units = {n: text for n, text in units.items() if not os.path.islink(os.path.join(sched_dir, n))}
    stale = sorted(n for n in units if _unit_differs(os.path.join(sched_dir, n), units[n]))
    if dry_run:
        return {"dry_run": True, "refresh_units": True, "profile": prof, "units_stale": stale}
    written, changed = _write_units(units, sched_dir)
    activated = _activate(changed, sched_dir, os_name, restart=set(changed), refresh_only=True) if enable and changed else []
    meta_path = os.path.join(state_dir, "machine.json")
    try:
        with open(meta_path, "r", encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        meta = {"profile": prof}
    meta.update(units=written, units_changed=changed, units_refreshed_at=int(time.time()))
    os.makedirs(state_dir, exist_ok=True)
    with open(meta_path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return {"refresh_units": True, "profile": prof, "os": os_name, "units": written, "units_changed": changed,
            "activated": activated, "bin_path": meta.get("bin_path")}


def _unit_differs(path: str, content: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read() != content
    except OSError:
        return True


def units_stale(home_dir: str | None = None) -> dict[str, Any] | None:
    """Installed scheduler units that differ from what this code would render (doctor `units-stale`).
    None when no install is recorded on this host (nothing to compare)."""
    home = os.path.expanduser(home_dir or "~")
    state_home = os.environ.get("XDG_STATE_HOME") or os.path.join(home, ".local", "state")
    meta = None
    for state in (state_home, os.path.join(home, ".local", "state")):
        try:
            with open(os.path.join(state, "siso-disk", "machine.json"), encoding="utf-8") as fh:
                meta = json.load(fh)
            break
        except (OSError, ValueError):
            continue
    if not isinstance(meta, dict) or meta.get("profile") not in GUARD_FLOOR_GIB:
        return None
    prof = meta["profile"]
    bin_path = meta.get("bin_path") or os.path.join(home, ".local", "bin", "siso-disk")
    if prof.startswith("mac-"):
        if platform.system() != "Darwin":
            return None
        units = _render_launchagents(bin_path, home, profile=prof)
        sched_dir = os.path.join(home, "Library", "LaunchAgents")
    else:
        if platform.system() != "Linux":
            return None
        units = _render_systemd_units(bin_path, profile=prof)
        sched_dir = os.path.join(home, ".config", "systemd", "user")
    stale = sorted(n for n in units if _unit_differs(os.path.join(sched_dir, n), units[n]))
    return {"profile": prof, "stale": stale, "checked": len(units)}


def install_agent(
    profile: str,
    home_dir: str | None = None,
    install_root: str | None = None,
    enable_schedulers: bool = True,
    stage_only: bool = False,
    overwrite_policy: bool = False,
    dry_run: bool = False,
    merge_existing_policy: bool = False,
    refresh_units: bool = False,
) -> dict[str, Any]:
    """One-command rebuildable installer for Linux workstations, Mac servers, client Macs, and Linux VPSes.

    Every install rewrites the scheduler units, so a host never keeps an older cadence. `refresh_units=True` only
    re-renders and rewrites the units (no code copy, no policy change), then reloads and restarts changed timers.
    """
    prof = PROFILE_ALIASES.get(profile.lower())
    if not prof:
        raise ValueError(
            f"unknown profile {profile!r}; expected linux-workstation | mac-server | mac-client | mac-client-local-only | linux-vps"
        )

    home = os.path.expanduser(home_dir or "~")
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # P1-7: Always copy immutable runtime code into ~/.local/share/siso-disk so timers never run from a mutable worktree!
    stable_root = install_root or os.path.join(home, ".local", "share", "siso-disk")
    bin_path = os.path.join(home, ".local", "bin", "siso-disk")
    # An explicit install home owns its policy, even when the caller exports XDG settings.
    config_home = os.path.join(home, ".config")
    if home_dir is None:
        config_home = os.environ.get("XDG_CONFIG_HOME") or config_home
    policy_path = os.path.expanduser(os.path.join(config_home, "siso-disk", "policy.json"))
    state_dir = os.path.join(home, ".local", "state", "siso-disk")
    log_dir = os.path.join(state_dir, "logs")

    os_name = platform.system()
    target_os = "Darwin" if prof.startswith("mac-") else "Linux"
    if stage_only:
        # Stage for the requested target, never overwrite the staging host's policy, role or other profiles.
        state_dir = os.path.join(state_dir, "staged-units", prof)
        sched_dir = state_dir
        policy_path = os.path.join(state_dir, "policy.json")
        enable_schedulers = False
    elif os_name != target_os:
        raise ValueError("profile does not match this OS. Use --stage-only to prepare another platform")
    elif os_name == "Darwin":
        sched_dir = os.path.join(home, "Library", "LaunchAgents")
    else:
        sched_dir = os.path.join(home, ".config", "systemd", "user")

    if target_os == "Darwin":
        units = _render_launchagents(bin_path, home, profile=prof)
    else:
        units = _render_systemd_units(bin_path, profile=prof)

    planned_files = [os.path.join(sched_dir, name) for name in sorted(units)]
    if refresh_units:
        if stage_only:
            raise ValueError("--refresh-units updates the live scheduler; it cannot be combined with --stage-only")
        return _refresh_units(units, sched_dir, os_name, prof, state_dir, enable_schedulers, dry_run)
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

    os.makedirs(sched_dir, mode=0o700, exist_ok=True)

    # P2-stage-only fix: On --stage-only, do NOT overwrite live ~/.local/share/siso-disk or repoint ~/.local/bin!
    helper_status = "skipped-stage-only"
    if not stage_only:
        os.makedirs(os.path.dirname(bin_path), exist_ok=True)
        os.makedirs(os.path.dirname(policy_path), exist_ok=True)
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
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
            from disk_os.release import manifest
            Path(stable_root, "release.json").write_text(json.dumps(manifest(), sort_keys=True) + "\n")
            for doc in ("AGENTS.md", "INVARIANTS.md", "STATE.md", "ITERATION-PLAYBOOK.md", "ARCHITECTURE.md", "LICENSE", "README.md",
                        "house.json"):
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
    policy_added: list[str] = []
    if overwrite_policy or not os.path.exists(policy_path):
        with open(policy_path, "w", encoding="utf-8") as fh:
            json.dump(build_profile_policy(prof, home), fh, indent=2)
            fh.write("\n")
        policy_written = True
    elif merge_existing_policy:
        with open(policy_path, "r", encoding="utf-8") as fh:
            existing = json.load(fh)
        merged, policy_added = merge_policy(existing, build_profile_policy(prof, home))
        if policy_added:
            backup = f"{policy_path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
            shutil.copy2(policy_path, backup)
            tmp_pol = f"{policy_path}.tmp.{os.getpid()}"
            with open(tmp_pol, "w", encoding="utf-8") as fh:
                json.dump(merged, fh, indent=2)
                fh.write("\n")
            os.replace(tmp_pol, policy_path)
            policy_written = True

    written_units, units_changed = _write_units(units, sched_dir)

    activated: list[str] = (
        _activate(list(units), sched_dir, os_name, restart=set(units_changed)) if enable_schedulers else []
    )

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
        "policy_written": policy_written,
        "policy_added": policy_added,
        "units": written_units,
        "units_changed": units_changed,
        "activated": activated,
    }
    with open(os.path.join(state_dir, "machine.json"), "w", encoding="utf-8") as fh:
        json.dump(machine_meta, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return machine_meta


_PATTERN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,95}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:+-]{1,64}$")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PATH_PREFIX_MARKERS = ("/users/", "/home/", "/volumes/", "/private/", "/var/", "/tmp/", "/etc/", "/root/", "c:\\", "\\\\")
_BUCKET_RANGE_RE = re.compile(
    r"^(?:>=|>)?\s*(\d+(?:\.\d+)?)\s*(kib|kb|k|mib|mb|m|gib|gb|g|tib|tb|t|b)?"
    r"\s*(?:-|to|\.\.)\s*(\d+(?:\.\d+)?)\s*(kib|kb|k|mib|mb|m|gib|gb|g|tib|tb|t|b)?$",
    re.IGNORECASE,
)
_BUCKET_SINGLE_RE = re.compile(
    r"^(?:>=|>)?\s*(\d+(?:\.\d+)?)\s*(kib|kb|k|mib|mb|m|gib|gb|g|tib|tb|t|b)?\s*\+?$",
    re.IGNORECASE,
)
_UNIT_TO_GIB = {
    "b": 1.0 / (1024**3),
    "k": 1.0 / (1024**2),
    "kb": 1.0 / (1024**2),
    "kib": 1.0 / (1024**2),
    "m": 1.0 / 1024.0,
    "mb": 1.0 / 1024.0,
    "mib": 1.0 / 1024.0,
    "g": 1.0,
    "gb": 1.0,
    "gib": 1.0,
    "t": 1024.0,
    "tb": 1024.0,
    "tib": 1024.0,
}


def _string_looks_private(val: str) -> bool:
    if "\n" in val or "\r" in val or "@" in val or "\\" in val or "~" in val:
        return True
    if val.startswith("/") or len(val) > 160:
        return True
    low = val.lower()
    if any(marker in low for marker in _PATH_PREFIX_MARKERS):
        return True
    if _IPV4_RE.search(val):
        return True
    return False


def _fallback_validate_edge_case_event(ev: Any) -> bool:
    """Strict zero-path/zero-PII fallback validator when `disk_os.catalog` is not yet installed."""
    if not isinstance(ev, dict):
        return False
    pid = ev.get("pattern_id")
    if not isinstance(pid, str) or not _PATTERN_ID_RE.match(pid):
        return False
    for key in ("os", "fs", "reclaim_class", "node", "node_id"):
        val = ev.get(key)
        if val is not None and (not isinstance(val, str) or not _SAFE_TOKEN_RE.match(val)):
            return False
    for val in ev.values():
        if isinstance(val, str) and _string_looks_private(val):
            return False
        if isinstance(val, (list, tuple)):
            for item in val:
                if isinstance(item, str) and _string_looks_private(item):
                    return False
        elif isinstance(val, dict):
            for sub in val.values():
                if isinstance(sub, str) and _string_looks_private(sub):
                    return False
    return True


def _validate_pattern_event(ev: Any) -> bool:
    """Validate an edge-case event via `catalog.validate_edge_case_event`, failing closed on any error."""
    if not isinstance(ev, dict):
        return False
    validator = None
    try:
        from disk_os import catalog

        validator = getattr(catalog, "validate_edge_case_event", None)
    except Exception:
        validator = None
    if callable(validator):
        try:
            res = validator(ev)
        except Exception:
            return False
        if isinstance(res, tuple):
            return bool(res[0]) if res else False
        return bool(res)
    return _fallback_validate_edge_case_event(ev)


def _bytes_bucket_low_gib(bucket: Any) -> float:
    """Lower bound in GiB for a privacy-safe size bucket string (e.g. '1-5GiB' -> 1.0, '50GiB+' -> 50.0)."""
    try:
        from disk_os import catalog

        table = getattr(catalog, "BYTES_BUCKET_LOW_GIB", None)
        if isinstance(table, dict) and isinstance(bucket, str) and bucket in table:
            val = table[bucket]
            if isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0:
                return float(val)
    except Exception:
        pass
    if not isinstance(bucket, str):
        return 0.0
    s = bucket.strip()
    if not s or s.startswith("<"):
        return 0.0
    m = _BUCKET_RANGE_RE.match(s)
    if m:
        num = float(m.group(1))
        unit = (m.group(2) or m.group(4) or "gib").lower()
        return max(0.0, num * _UNIT_TO_GIB.get(unit, 1.0))
    m = _BUCKET_SINGLE_RE.match(s)
    if m:
        num = float(m.group(1))
        unit = (m.group(2) or "gib").lower()
        return max(0.0, num * _UNIT_TO_GIB.get(unit, 1.0))
    return 0.0


def rollup_fleet_patterns(sources: Iterable[str | tuple[str, str]]) -> dict[str, Any]:
    """Aggregate privacy-validated `edge-cases.jsonl` events across enrolled machines.

    Every event is validated through `catalog.validate_edge_case_event(ev)`; invalid or PII-bearing lines
    increment `rejected_events` and are never stored or echoed.
    """
    total_events = 0
    rejected_events = 0
    skipped_local_only_files = 0
    nodes_seen: set[str] = set()
    by_pattern: dict[str, dict[str, Any]] = {}

    for idx, src in enumerate(sources):
        explicit_node: str | None = None
        if isinstance(src, tuple) and len(src) == 2:
            explicit_node = str(src[0]) if src[0] is not None else None
            filepath = os.fspath(src[1])
        else:
            filepath = os.fspath(src)
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            continue

        file_blocked_local_only = False
        for raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            if len(line) > 65536:
                rejected_events += 1
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                rejected_events += 1
                continue
            if isinstance(ev, dict) and (ev.get("local_only") is True or ev.get("export_allowed") is False):
                file_blocked_local_only = True
                break
            if not _validate_pattern_event(ev):
                rejected_events += 1
                continue
            pid = ev.get("pattern_id")
            if not isinstance(pid, str) or not pid.strip():
                rejected_events += 1
                continue

            ev_node = explicit_node
            if not ev_node:
                cand_node = ev.get("node") or ev.get("node_id")
                ev_node = cand_node if isinstance(cand_node, str) and cand_node.strip() else f"src:{idx}"

            total_events += 1
            nodes_seen.add(ev_node)
            bucket = by_pattern.setdefault(
                pid,
                {
                    "nodes": set(),
                    "occurrences": 0,
                    "est_gib_low": 0.0,
                    "os_seen": set(),
                    "fs_seen": set(),
                    "rules": Counter(),
                    "classes": Counter(),
                },
            )
            bucket["nodes"].add(ev_node)
            bucket["occurrences"] += 1
            bucket["est_gib_low"] += _bytes_bucket_low_gib(ev.get("bytes_bucket"))
            os_val = ev.get("os")
            if isinstance(os_val, str) and os_val.strip():
                bucket["os_seen"].add(os_val.strip())
            fs_val = ev.get("fs")
            if isinstance(fs_val, str) and fs_val.strip():
                bucket["fs_seen"].add(fs_val.strip())
            rule_val = ev.get("suggested_rule")
            if isinstance(rule_val, str) and rule_val.strip():
                bucket["rules"][rule_val.strip()] += 1
            cls_val = ev.get("reclaim_class")
            if isinstance(cls_val, str) and cls_val.strip():
                bucket["classes"][cls_val.strip()] += 1
        if file_blocked_local_only:
            skipped_local_only_files += 1

    patterns: list[dict[str, Any]] = []
    for pid, data in by_pattern.items():
        devices_affected = len(data["nodes"])
        est_gib_low = round(data["est_gib_low"], 2)
        impact_score = round(est_gib_low * max(1, devices_affected), 2)
        top_rule = min(data["rules"].items(), key=lambda kv: (-kv[1], kv[0]))[0] if data["rules"] else ""
        top_class = min(data["classes"].items(), key=lambda kv: (-kv[1], kv[0]))[0] if data["classes"] else ""
        patterns.append(
            {
                "pattern_id": pid,
                "devices_affected": devices_affected,
                "occurrences": data["occurrences"],
                "est_gib_low": est_gib_low,
                "impact_score": impact_score,
                "os_seen": sorted(data["os_seen"]),
                "fs_seen": sorted(data["fs_seen"]),
                "suggested_rule": top_rule,
                "reclaim_class": top_class,
            }
        )

    patterns.sort(key=lambda row: (-row["impact_score"], -row["occurrences"], row["pattern_id"]))
    return {
        "total_events": total_events,
        "rejected_events": rejected_events,
        "skipped_local_only_files": skipped_local_only_files,
        "nodes_count": len(nodes_seen),
        "patterns": patterns,
    }
