# SISO Disk OS (`siso-disk`) — Architecture

`siso-disk` is a fail-closed, kernel-native storage observability and proof-carrying cleanup engine built for multi-agent coding workstations (Linux Btrfs, macOS APFS, and POSIX).

## Core Principles
1. **Measure kernel truth, not `df` guesses:** On Btrfs, `BtrfsEngine` reads `/sys/fs/btrfs/<uuid>/allocation/*` and `devices/*/size * 512` directly without `sudo`, reporting real unallocated space, DUP metadata allocation, and `dynamic_reclaim`. On macOS, `ApfsEngine` reads APFS container free space and Volume UUID via `diskutil -plist`.
2. **Fail closed at every boundary:** `L0` Sacred overrides every rule; unknown or unleased directories default to `L4` Hold.
3. **Shed regenerable bulk before touching code (`L1.5` Hibernation):** Idle git checkouts shed only `git ls-files -z`-verified build directories (`node_modules`, `.next`, `dist`, `.turbo`, `target`, `__pycache__`) via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)` anchored at the worktree root FD—pruning nested git repos and preserving tracked fixtures, uncommitted edits, and `.env*` files.
4. **Transactional multi-owner leases & crash recovery:** `state.sqlite` (WAL, `synchronous=FULL`) stores per-owner lease tokens, workspace generation fences, and write-ahead operation intents (`PENDING → QUARANTINED → UNDOING|PURGING → UNDONE|PURGED`) so concurrent callers cannot race and crashes mid-move reconcile deterministically.
5. **Two-phase atomic quarantine + independent off-host verification:**
   - Local quarantine uses host-compiled C `siso_fs_helper` (`openat2` + `fstat` `(dev, ino)` + `renameat2(RENAME_NOREPLACE)` + `fsync`) with a SQLite-journaled 24-hour minimum hold and `<10ms` `siso-disk undo <op_id>`.
   - GitHub archival pushes create-only `refs/archive/<date>-<slug>` to a pinned push/fetch URL after live-remote `gitleaks git`, committed-tree LFS/submodule checks, and fresh empty-repo `git fetch` OID readback.
   - Cold Vault offload supports local or zero-daemon SSH forced-command `rclone serve restic --stdio --append-only` with typed (`lstat`/`readlink`/SHA-256) restore verification and per-tenant NDJSON receipts.

## Module Layout
```text
agents/harness/disk-os/
├── bin/siso-disk                 # Zero-dep CLI entrypoint
├── bin/check-all                 # Full verification & gitleaks runner
├── native/siso_fs_helper.c       # Target-header-compiled Linux syscall helper
├── disk_os/
│   ├── btrfs.py                  # Zero-sudo /sys/fs/btrfs telemetry + engine router
│   ├── apfs.py                   # macOS APFS container & Volume UUID adapter
│   ├── policy.py                 # Fail-closed 6-tier (L0/L1/L1.5/L2/L3/L4) evaluator
│   ├── scanner.py                # Read-only SQLite WAL indexer & worktree proof probe
│   ├── fs_ops.py                 # Python wrapper & compiler cache for siso_fs_helper
│   ├── leases.py                 # SQLite WAL multi-owner leases, intents & tenant receipts
│   ├── mutator.py                # Atomic 24h quarantine, undo, purge & L1.5 hibernation
│   ├── archive.py                # GitHub refs/archive/* & Restic Vault 2.0 verifiers
│   ├── release_receiver/         # Signed, database-aware installs for client machines (bin/siso-release-receive, docs/RELEASE-RECEIVER.md)
│   └── cli.py                    # CLI & strict JSON envelope (siso-disk.cli.v1)
├── INVARIANTS.md                 # Non-negotiable safety laws (INV-01..INV-09)
├── ITERATION-PLAYBOOK.md         # Multi-model adversarial review & test loop
└── tests/                        # Unit + 35-case real-FS / loopback-Btrfs adversarial suite
```
