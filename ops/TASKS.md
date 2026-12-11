# SISO Disk OS — Active Agent Backlog & Compounding Tasks

Managed via `siso-disk task list|add|done` (machine-local) and tracked here for universal ecosystem upgrades.

## Active Roadmap

| Priority | ID | Scope | Task | Acceptance Criteria |
|---|---|---|---|---|
| **P1** | `KRN-04` | Release Snapshots | `optimize-audit` **flags only** (never deletes) >=10 `*.prev-*`/`*.bak-*`/`releases/*` siblings under one parent; never ranks them by mtime (PROJECT-KERNELS §7) | Fixture with 12 `src.prev-<sha>` dirs raises one fingerprinted issue and deletes nothing; 3 dirs raise none |
| **P1** | `FLT-03` | Fleet Enrollment | `siso-disk enroll --tenant --role` + per-tenant push sink + tailnet ACL tag per tenant (`FLEET-100X` R3) | New node visible in 1h in its tenant view only; no operator SSH key needed |
| **P1** | `FLT-04` | Fleet Releases | Tagged sha256 releases + rings (`FLEET-100X` R4) | Skew flagged on page; rollback < 1 min |
| **P1** | `KRN-01` | Per-Project Kernels | Unify duplicate `pnpm` content-addressable stores per filesystem/subvolume via `.npmrc` `store-dir` | Single active `pnpm` store per subvolume; `optimize-audit` stops flagging `optimize:duplicate-pnpm-stores` |
| **P1** | `KRN-02` | Per-Project Kernels | Add shared `CARGO_TARGET_DIR` / `sccache` + Next.js `.next/cache` size cap across monorepo apps | Build cache growth per PR drops `>=50%`; zero `>1 GiB` per-worktree `target/` duplicates |
| **P1** | `KRN-03` | Local SQLite DBs | Safe local-only retention + `VACUUM INTO` maintenance hook during desktop app stop/update window | Reclaims freelist & trims old event rows without touching live WAL or crossing tenant boundaries |
| **P1** | `FLT-01` | Fleet Rollout | Roll out `siso-disk install-agent --profile mac-client` to secondary & client Macs | `siso-disk doctor` + `com.siso.disk-autopilot.plist` active with strictly local tenant-isolated policy |
| **P2** | `VLT-01` | Cold Storage | Scheduled weekly pure-tenant offload for `>14d` cold archives (`>500 MiB`, no `VAULT-RECEIPT.md`) | Verified `restic check` + restore diff + receipt committed before local blob swap |
| **P2** | `CI-01` | CI Workers | Bound CI worker clone caches (`siso-ci-work`, `actions-runner/_work`) via post-job workspace hibernation | CI clones stay `<6 GiB` steady-state without breaking build cache warmth |
| **P2** | `OBS-01` | Telemetry | Fleet rollup summary (`autopilot-runs.jsonl` + `issues.jsonl` across machines) | Single JSON report showing 30-day free-space trend, reclaimed GiB, and open alerts per host |
| **P1** | `OBS-02` | Telemetry | `top`/autopilot report represented/exclusive bytes (btdu-style sampling) beside apparent (`iss_0025`) | Reclaim estimates within 20% of the df delta on a reflink-heavy host |
| **P1** | `KRN-04` | Local SQLite DBs | Audit `<UNREACHABLE>` extents on CoW DBs and run online `btrfs filesystem defragment` (`iss_0026`) | A watched DB's dead extents stay < 10% of its size |
| **P2** | `CTR-01` | Containers | L1 `docker builder prune --filter until=72h`; report stale images/containers (`iss_0027`) | Build cache with zero users never exceeds 2 GiB for > 3 days |

## Recently Completed
- **`EPH-01` (Done, v2.5.0):** L1 agent-session scratch reaper (`ephemeral_roots`, INV-15, `tests/test_v25_ephemeral_sessions.py`).
- **`FLT-02` (Done, v2.4.0):** Fleet page says `STALE`/`NO SCAN`, `BURN: LEARNING`, `OLD vX` and `NOT ENROLLED` instead of guessing green (`tests/test_v24_fleet_states.py`).
- **`iss_0017` (Done, v2.3.1):** Heartbeat reads the scanner's real schema; unknown is `null`, never 0.
- **`V22-01` (Done):** Eliminated `2.5 GiB` hourly scan RAM spike via `--fast` mode, SQLite `worktree_cache` mtime caching, shallow build-dir precheck, and systemd `MemoryMax`/`CPUQuota`.
- **`V22-02` (Done):** Shipped fail-closed `siso-disk autopilot` (L1 caches, >48h L1.5 hibernation, expired L2 purge, kernel/swap audit, auto-issue filing) + `discover_service_referenced_paths()` guard.
- **`V22-03` (Done):** Shipped `<15ms` fail-open live multi-owner lease hook (`hooks/siso-disk-lease-hook`) and 1-command `siso-disk install-agent` (Linux systemd + macOS LaunchAgents).
- **`V22-04` (Done):** Deployed public product page and flipped `github.com/siso-os/siso-disk-os` public under `gate.mode = enforce`.
