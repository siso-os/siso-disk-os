# SISO Disk OS — Live State & Phase Tracker

## Current Phase
- **Phase 1 (Read-Only Core & Skill):** COMPLETE — pure Python 3.11+ stdlib + `sqlite3` CLI (`doctor`, `scan --fast` + mtime-cached full scan, `top`, `blame`, `dirty`, `plan`), zero-privilege Btrfs sysfs + macOS APFS + POSIX telemetry, `truncated`-safe `blame`, and `disk-os` global skill.
- **Phase 2A (Hardened Safety & Mutation Engine):** COMPLETE — host-compiled C11 syscall helper (`openat2`/`renameat2`/`statx` with `STATX_BTIME` & `safe-rmdir-beneath`), SQLite WAL multi-owner lease & write-ahead intent journal, atomic `UNDOING`/`PURGING` transition locks, 24h quarantine + `<10ms` `undo`, L1.5 `hibernate` (`git ls-files -z` + nested-repo pruning + systemd/LaunchAgent service-ref immunity), live-remote `gitleaks` GitHub `refs/archive/*`, Vault 2.0 Restic typed restore check.
- **Phase 2B (Vault 2.0 & Supervised Reclaim):** COMPLETE — zero-daemon per-tenant SSH forced command (`rclone serve restic --stdio --append-only` after Volume UUID check) verified with `--append-only` deletion rejection & byte-identical SHA-256 restore drills.
- **Phase 3 (v2.2 Autonomous Cleanup Agent Managing System & Public MIT Launch):** COMPLETE — fail-closed `siso-disk autopilot` (L1 caches, `>48h` L1.5 hibernation, expired 24h L2 purge, kernel/swap audit), `siso-disk optimize-audit` per-project storage kernel analyzer, `siso-disk issue` / `task` compounding trackers (`ops/ISSUES.jsonl`, `ops/SOLVED-ISSUES.md`, `ops/PROJECT-KERNELS.md`, `ops/TASKS.md`, `ops/RESEARCH-INDEX.md`), `<15ms` fail-open live lease hook (`hooks/siso-disk-lease-hook`), 1-command rebuildable multi-device bootstrap (`siso-disk install-agent --profile linux-workstation|mac-server|mac-client`), and public MIT launch at `github.com/siso-os/siso-disk-os`.
- **v2.5 (Agent-session scratch):** `ephemeral_roots` policy key + L1 session reaper in autopilot (INV-15). Live laptop 2026-12-07: 34 idle sessions reaped, 16 held, 14.5 GiB freed by df. Open next: exclusive-byte reporting (`OBS-02`), CoW SQLite dead extents (`KRN-04`), Docker build cache (`CTR-01`).

## Verified Benchmarks
- `siso-disk doctor`: ~4–15ms on Linux Btrfs, ~165ms on macOS APFS (zero `sudo`)
- `siso-disk scan --fast`: `<5s`, `<80 MB` RAM (hourly systemd `MemoryMax=384M`, `CPUQuota=35%`)
- `siso-disk scan` (full incremental): mtime-cached `worktree_cache` skips unchanged lanes in `0.05ms`
- Adversarial & regression suite: `agents/harness/disk-os/bin/check-all` 100% PASS (24 real-FS test methods incl. loopback Btrfs, Restic restore, autopilot, lease hook, service-ref guard, and fleet bootstrap)
