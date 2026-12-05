# Multi-Device Fleet Bootstrap Guide

Rebuildable, 1-command onboarding for **Linux workstations**, **macOS servers**, and **client/secondary Macs** — strictly tenant-isolated by profile.

## 1. Install on Any Machine

Clone or sync `siso-disk-os` into `~/.local/share/siso-disk`, then run:

```bash
# Linux developer workstation (Btrfs / ext4 + systemd timers + compiled C11 helper)
~/.local/share/siso-disk/bin/siso-disk install-agent --profile linux-workstation

# macOS build / always-on server (APFS + LaunchAgents every 1h/6h)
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
    - `com.siso.disk-scan.plist` — hourly `--fast`
    - `com.siso.disk-autopilot.plist` — every 6h fail-closed autopilot (respects live `ps` args & all `LaunchAgents/*.plist` referenced paths!)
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
