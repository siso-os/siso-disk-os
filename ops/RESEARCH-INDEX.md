# Research & Architecture Knowledge Index

Indexed map of all design research, live forensics, protocol specifications, and multi-model red-team audits behind **SISO Disk OS**. Read these before proposing structural changes so past lessons compound rather than repeat.

## 1. Core Architecture & Protocol
- [ARCHITECTURE.md](../ARCHITECTURE.md) — Modular layout (`btrfs`/`apfs` engines, C11 `siso_fs_helper`, SQLite WAL multi-owner leases, write-ahead intent journal, L1.5 hibernation, Vault 2.0, `autopilot`, `tracker`, `fleet`).
- [INVARIANTS.md](../INVARIANTS.md) — Hard fail-closed invariants (`INV-01` through `INV-11`) that no feature or timer may violate.
- [ITERATION-PLAYBOOK.md](../ITERATION-PLAYBOOK.md) — Fast 4-step change loop, multi-model red-team gate, and verification commands.

## 2. Operational Compounding Ledgers
- [SOLVED-ISSUES.md](./SOLVED-ISSUES.md) & [ISSUES.jsonl](./ISSUES.jsonl) — 16+ real-world incidents & red-team findings with exact root causes and regression test names.
- [PROJECT-KERNELS.md](./PROJECT-KERNELS.md) — Per-project storage kernel optimization rules (pnpm/Next.js/Rust/Python/Playwright/SQLite/Btrfs/APFS).
- [TASKS.md](./TASKS.md) — Active backlog for ongoing optimization and multi-device fleet rollout.
- [FLEET-BOOTSTRAP.md](./FLEET-BOOTSTRAP.md) — 1-command rebuildable provisioning for Linux workstations, macOS servers, and client Macs.

## 3. Verified Engineering Decisions (Why We Built It This Way)
1. **Why C11 `openat2`/`renameat2`/`statx` instead of pure Python `shutil`:** Standard Python path operations cannot enforce `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` or `RENAME_NOREPLACE` atomically on Linux. A 316-LOC dependency-free C11 helper closes symlink-swap, cross-mount, and rename-overwrite TOCTOU attacks at the kernel syscall boundary.
2. **Why SQLite WAL Multi-Owner Leases instead of scalar git config / JSON files:** Multiple concurrent coding agents can share a worktree. Token-scoped `lease_owners` + monotonic generation fences ensure one agent settling never exposes a sibling's workspace.
3. **Why Zero-Daemon Vault 2.0 (`rclone serve restic --stdio --append-only`):** Eliminates background HTTP daemons, open ports, and macOS TCC `EPERM` issues while proving external volume UUID mount state before accepting writes and rejecting client-side `forget --prune` at the server.
4. **Why L1.5 Workspace Hibernation beats aggressive deletion:** 80–95% of worktree disk usage is regenerable build/dependency directories (`node_modules`, `.next`, `dist`, `.turbo`, `target`). Shedding only `git ls-files -z`-verified, nested-repo-pruned, secret-free build dirs reclaims tens of GiB on *dirty* lanes with zero risk to code or `.env` files.
5. **Why Fast Hourly + Incremental 6-Hourly Scans:** Walking hundreds of worktrees via `git status` + `git ls-files` every hour wastes gigabytes of page cache. Fast `<5s` hourly health scans paired with mtime-cached 6-hourly worktree indexing keep observability instant (`4–15ms` queries) under `<384 MB` RAM.
