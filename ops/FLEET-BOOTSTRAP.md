# Multi-Device Fleet Bootstrap Guide

Rebuildable, 1-command onboarding for **Linux workstations**, **macOS servers**, and **client/secondary Macs** — strictly tenant-isolated by profile.

## Before rollout

Upgrade collectors first. Versions before 2.7 have a strict schema that can reject unknown swap, unknown measured
deltas or a macOS pressure warning. Check each machine locally before enabling any scheduled cleanup.

```bash
# No installation or cleanup. Use the workload's actual measured peak per worker.
bin/siso-disk capacity --profile linux-vps --path . --jobs 2 --disk-gib 1 --ram-gib 0.5 --json
# Prepare only the target profile under ~/.local/state/siso-disk/staged-units/<profile>/.
bin/siso-disk install-agent --profile linux-vps --stage-only
```

Staging prepares a local template. It leaves the active role, policy, units and binary unchanged. Prepare it on the intended
machine for paths and discovery to match. Never transfer a filled-in policy, machine metadata, index or run ledger to another
client. The Linux VPS profile schedules only the hourly heartbeat. Default disk floors in GiB are 23 for a Linux VPS,
25 for a Linux workstation, 20 for a Mac client and 30 for a Mac server. Explicit floors take precedence.

## 1. Install on Any Machine

Clone or sync `siso-disk-os` into `~/.local/share/siso-disk`, then run:

```bash
# Linux developer workstation (Btrfs / ext4 + systemd timers + compiled C11 helper)
~/.local/share/siso-disk/bin/siso-disk install-agent --profile linux-workstation

# macOS build / always-on server (APFS + hourly guard, daily autopilot)
~/.local/share/siso-disk/bin/siso-disk install-agent --profile mac-server

# Secondary or client Mac (strictly local-only policy; zero shared SISO/server mounts)
~/.local/share/siso-disk/bin/siso-disk install-agent --profile mac-client
```

## 2. What `install-agent` Provisions Automatically
- Compiles `native/siso_fs_helper.c` with `-O2 -Wall -Wextra -Werror -std=c11` on Linux.
- Links `~/.local/bin/siso-disk` cleanly.
- Creates a profile-scoped `~/.config/siso-disk/policy.json` (preserves any existing custom policy unless `--force-policy` is passed).
- Installs & activates resource-bounded schedulers:
  - **Linux (`~/.config/systemd/user/`):**
    - `siso-disk-scan.timer` — hourly `--fast` (`<5s`, `MemoryMax=384M`, `CPUQuota=35%`)
    - `siso-disk-scan-full.timer` — 6-hourly mtime-cached worktree index (`MemoryMax=512M`, `CPUQuota=40%`)
    - `siso-disk-autopilot.timer` — daily fail-closed L1 cache prune + `>48h` L1.5 hibernation + expired L2 purge + kernel/project audit (`MemoryMax=512M`)
    - `siso-disk-reconcile.timer` — daily crash-intent reconciliation + health check
  - **macOS (`~/Library/LaunchAgents/`):**
    - `com.siso.disk-scan.plist` — hourly `--fast` and heartbeat
    - `com.siso.disk-guard.plist` — hourly on Mac servers. When an external scan owns the index, the applied guard
      refreshes the local heartbeat even in cooldown, without scheduling another scan.
    - `com.siso.disk-autopilot.plist` — daily fail-closed autopilot (respects live `ps` args & all `LaunchAgents/*.plist` referenced paths!)
- Writes `~/.local/state/siso-disk/machine.json` with host profile, OS, filesystem engine, and installed units.

## 3. Wire Live Multi-Owner Session Leases (Claude Code & Codex)
Add `hooks/siso-disk-lease-hook` to `SessionStart` (`acquire <kind>`) and `SessionEnd` (`settle <kind>`):

```json
{
  "hooks": {
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "~/.local/share/siso-disk/hooks/siso-disk-lease-hook acquire claude" }] }],
    "SessionEnd": [{ "hooks": [{ "type": "command", "command": "~/.local/share/siso-disk/hooks/siso-disk-lease-hook settle claude" }] }]
  }
}
```

Always fail-open (`exit 0`, `<20ms`): an active agent session mathematically blocks unattended hibernation or quarantine on its worktree.

## 4. Verify After Provisioning
```bash
siso-disk doctor
siso-disk optimize-audit
siso-disk autopilot            # dry-run preview
siso-disk issue list --status open
```

## A machine that takes no updates by itself

`bin/push-release <ssh-host> <profile>` brings it to the release installed on this machine, and says `current` when it has that already.
Put it in a timer: a copy made once by hand is old the next day. Then look at that machine's `policy.json`. A client profile starts with no
`tmp_roots`, `compress_folders` or `finished_copies`, and without them every clean-up frees nothing.
