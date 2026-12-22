<p align="center">
  <a href="https://disk-os.sisolabs.space/"><img src="./assets/banner.webp" width="820" alt="SISO Disk OS: stops parallel coding agents from filling and wrecking your disk."></a>
</p>

# SISO Disk OS (`siso-disk`)

**Stops parallel coding agents from filling and wrecking your disk.** See what is filling it in milliseconds, free space without touching your work, and undo a cleanup for 24 hours.

![SISO Disk OS Live Terminal Demo](./assets/hero.svg)

**Fail-closed, kernel-native storage observability, multi-owner workspace leases, L1.5 build-dir hibernation, and proof-carrying archival for AI coding agent fleets.**

Zero external Python dependencies (Python 3.11+ stdlib + `sqlite3` + optional 260-line host-compiled Linux C syscall helper).

---

## Why `siso-disk` Exists

Parallel AI coding agents (Claude Code, Codex, Gemini, T3 Code) quietly destroy workstation disks through 50+ worktrees, duplicate `node_modules`, Btrfs DUP metadata exhaustion, forgotten SQLite copies, and ignored `.env` files that raw `git worktree remove` silently deletes.

`siso-disk` replaces slow `du` walks and reckless `rm -rf` scripts with:
- **`<25ms` kernel-native health & growth attribution** (`doctor`, `top`, `blame`, `dirty`, `plan`)
- **L1.5 Workspace Hibernation** — sheds `git ls-files -z`-verified `node_modules` / `.next` / `dist` / `target` from idle lanes (**even dirty ones**) while leaving `.git`, edits, nested repos, and `.env*` untouched
- **Multi-owner SQLite WAL leases & crash-safe 24h quarantine** — `openat2` + `renameat2(RENAME_NOREPLACE)` atomic moves with `<10ms` `siso-disk undo <op_id>` and `<15ms` fail-open Claude/Codex `SessionStart`/`SessionEnd` lease hooks
- **Autonomous Cleanup Agent & Per-Project Storage Kernel Optimizer** — `siso-disk autopilot --apply`, `siso-disk optimize-audit`, compounding `issue`/`task` ledgers (`ops/`), and 1-command `siso-disk install-agent` across Linux (`systemd` with `MemoryMax`/`CPUQuota`) and macOS (`LaunchAgents`)
- **Proof-carrying off-host routing** — create-only same-repo GitHub `refs/archive/*` (live-remote `gitleaks` + empty-repo fetch readback) & zero-daemon `rclone serve restic --stdio --append-only` Vault offloads with byte-identical restore verification

## Quickstart

```bash
# 1. Inspect filesystem & Btrfs/APFS metadata health in <15ms (zero sudo)
siso-disk doctor

# 2. Fast hourly scan (<5s, <80 MB RAM) or incremental mtime-cached full scan
siso-disk scan --fast
siso-disk scan

# 3. Query consumers, growth deltas, L4 blockers, and per-project storage kernels
siso-disk top --limit 15
siso-disk blame --since 24h
siso-disk dirty
siso-disk optimize-audit

# 4. Autonomous fail-closed cleanup & rebuildable fleet bootstrap
siso-disk autopilot              # dry-run preview
siso-disk autopilot --apply      # L1 caches (>24h) + L1.5 idle lanes (>48h) + expired L2 purge
siso-disk install-agent --profile linux-workstation   # or mac-server | mac-client

# 5. Compounding issues & tasks ledger
siso-disk issue list
siso-disk task list
```

## Safety Invariants & Verification

Every safety invariant ([`INVARIANTS.md`](./INVARIANTS.md), `INV-01`–`INV-09`) is backed by real-filesystem adversarial tests (including loopback Btrfs subvolumes, `openat2` symlink/TOCTOU refusal, crash reconciliation, live `gitleaks` history scanning, and byte-identical Restic restore drills):

```bash
agents/harness/disk-os/bin/check-all
```

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for module boundaries and [`ITERATION-PLAYBOOK.md`](./ITERATION-PLAYBOOK.md) for the multi-model adversarial iteration workflow.

## License

MIT — see [`LICENSE`](./LICENSE).

<!-- siso-os:ask -->
---

Want this set up for your business? [Talk to us](https://www.sisolabs.space/book-demo/?for=software&from=siso-disk-os)
<!-- /siso-os:ask -->
