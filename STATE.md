# SISO Disk OS — Live State & Phase Tracker

## Current Phase
- **Phase 1 (Read-Only Core & Skill):** COMPLETE — pure Python 3.11+ stdlib + `sqlite3` CLI (`doctor`, `scan`, `top`, `blame`, `dirty`, `plan`), zero-privilege Btrfs sysfs + macOS APFS + POSIX telemetry, `truncated`-safe `blame`, and 18-line `disk-os` global skill.
- **Phase 2A (Hardened Safety & Mutation Engine):** COMPLETE — host-compiled C syscall helper (`openat2`/`renameat2`/`statx` with `STATX_BTIME` & `safe-rmdir-beneath`), SQLite WAL multi-owner lease & write-ahead intent journal, atomic `UNDOING`/`PURGING` transition locks, 24h quarantine + `<10ms` `undo`, L1.5 `hibernate` (`git ls-files -z` + nested-repo pruning), live-remote `gitleaks` GitHub `refs/archive/*`, Vault 2.0 Restic typed restore check, and **35-case real-FS adversarial suite** (incl. loopback Btrfs + Codex security audit fixes).
- **Phase 2B (Vault 2.0 & Supervised Reclaim):** LIVE — zero-daemon per-tenant SSH forced command (`rclone serve restic --stdio --append-only` after Volume UUID check) verified with `--append-only` deletion rejection & byte-identical SHA-256 restore drills.
- **Phase 3 (Autonomous Loop & MIT Open-Source Release):** IN PROGRESS — T3 built-in cleanup, Claude `SessionEnd` lease hook, APFS adapter, hero demo media, and MIT export to `siso-os/siso-disk-os`.

## Verified Benchmarks
- `siso-disk doctor`: ~6–21ms (zero `sudo`, byte-exact `/sys/fs/btrfs` & macOS APFS math)
- `siso-disk top` / `plan` / `dirty` / `blame`: 4–28ms from SQLite WAL index
- Adversarial & regression suite: `agents/harness/disk-os/bin/check-all` 100% PASS (incl. real loopback Btrfs & Restic restore)
