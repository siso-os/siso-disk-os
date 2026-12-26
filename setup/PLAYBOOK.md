# Set up Disk OS on this machine

Work locally as the owner. Keep private paths and diagnostic output on the device.
Use Python 3.11+ and Git. Fetch the latest stable release from
[siso-os/siso-disk-os](https://github.com/siso-os/siso-disk-os/releases/latest).
Verify SHA256SUMS against the archive and the embedded commit against the trusted
tag as described in [UPDATING.md](../UPDATING.md). Stop if verification fails.
If Disk OS is already installed, follow that upgrade guide instead.

## First 60 seconds

From the verified, unpacked release, check the OS, architecture, mount type and free
space. Start with a bounded survey. The scan writes a local index. It never deletes files.

```sh
uname -sm
df -h .
./bin/siso-disk doctor --json
./bin/siso-disk scan --fast
./bin/siso-disk top --limit 10
./bin/siso-disk update --status --json
```

Report the biggest consumers and free space first. Label partial measurements.
Distinguish APFS clones or Btrfs shared extents from reclaimable bytes. Check
project roots, Git worktrees, package managers, build caches, running coding agents,
existing hooks and scheduled jobs. Inspect names and sizes only. Leave credentials,
databases, active work, agent-owned worktrees and unknown paths alone.

## One consent plan

Show the user a single short plan with the proposed install location, protected
roots, verified rebuildable caches, expected effects, rollback and optional automation.
Default to manual operation. Ask for approval once, with scheduling, hooks and
automatic deletion listed as separate opt-ins. A yes to installation alone grants
none of those. On refusal record `declined` and stop.

## Install and preview

1. Use the release CLI to run `update --from-version 0.0.0 --record-event started`
   with a private `--receipt` containing the initial doctor summary. Here 0.0.0
   denotes a fresh install. Use this same version argument for the closing event.
2. Keep the verified release intact in a private, versioned directory. Link its
   `bin/siso-disk` into the user's PATH without replacing an existing command.
   Keep distribution metadata alongside the program.
3. Respect `SISO_DISK_POLICY` or use `${XDG_CONFIG_HOME:-$HOME/.config}/siso-disk/policy.json`.
   Back up existing settings. Write mode 0600 with actual approved absolute paths.
   Start with a narrow policy like this and replace the example roots.

```json
{
  "scan_roots": ["~/Projects"],
  "sacred_paths": ["~/Documents"],
  "cache_paths": [],
  "worktree_roots": [],
  "tmp_roots": []
}
```

4. Add only confirmed rebuildable caches. Preserve deliberate exclusions and empty
   lists. Run `siso-disk scan --fast`, `siso-disk top` and `siso-disk autopilot`
   **without --apply**. Show what would be touched and what stays protected.
5. Only with explicit consent, inspect `siso-disk install-agent --help` and preview
   the matching profile using `--dry-run`. Review each generated unit for cleanup
   commands before enabling it. A loaded agent can run deletion jobs. Keep such
   jobs disabled without explicit deletion consent. Wire only approved hooks.

## Verify and record

Resolve `command -v siso-disk`, run `siso-disk doctor --json`, compare against the
first audit and verify the active policy and scheduler state. Record `completed`
with actual applied, skipped, kept and doctor results using the
[receipt examples](../UPDATING.md). If verification fails, restore backed-up files
and record `stopped`. Check `siso-disk update --status` for an unfinished transition.
Report the installed version, protected data, any enabled jobs and how to undo them.
