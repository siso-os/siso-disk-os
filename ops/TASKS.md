# SISO Disk OS — Active Agent Backlog & Compounding Tasks

Managed via `siso-disk task list|add|done` (machine-local) and tracked here for universal ecosystem upgrades.

## Active Roadmap

| Priority | ID | Scope | Task | Acceptance Criteria |
|---|---|---|---|---|
| **P1** | `KRN-01` | Per-Project Kernels | Unify duplicate `pnpm` content-addressable stores per filesystem/subvolume via `.npmrc` `store-dir` | Single active `pnpm` store per subvolume; `optimize-audit` stops flagging `optimize:duplicate-pnpm-stores` |
| **P1** | `KRN-02` | Per-Project Kernels | Add shared `CARGO_TARGET_DIR` / `sccache` + Next.js `.next/cache` size cap across monorepo apps | Build cache growth per PR drops `>=50%`; zero `>1 GiB` per-worktree `target/` duplicates |
| **P1** | `KRN-03` | Local SQLite DBs | Safe local-only retention + `VACUUM INTO` maintenance hook during desktop app stop/update window | Reclaims freelist & trims old event rows without touching live WAL or crossing tenant boundaries |
| **P1** | `FLT-01` | Fleet Rollout | Roll out `siso-disk install-agent --profile mac-client` to secondary & client Macs | `siso-disk doctor` + `com.siso.disk-autopilot.plist` active with strictly local tenant-isolated policy |
| **P2** | `VLT-01` | Cold Storage | Scheduled weekly pure-tenant offload for `>14d` cold archives (`>500 MiB`, no `VAULT-RECEIPT.md`) | Verified `restic check` + restore diff + receipt committed before local blob swap |
| **P2** | `CI-01` | CI Workers | Bound CI worker clone caches (`siso-ci-work`, `actions-runner/_work`) via post-job workspace hibernation | CI clones stay `<6 GiB` steady-state without breaking build cache warmth |
| **P2** | `OBS-01` | Telemetry | Fleet rollup summary (`autopilot-runs.jsonl` + `issues.jsonl` across machines) | Single JSON report showing 30-day free-space trend, reclaimed GiB, and open alerts per host |

## Recently Completed
- **`V22-01` (Done):** Eliminated `2.5 GiB` hourly scan RAM spike via `--fast` mode, SQLite `worktree_cache` mtime caching, shallow build-dir precheck, and systemd `MemoryMax`/`CPUQuota`.
- **`V22-02` (Done):** Shipped fail-closed `siso-disk autopilot` (L1 caches, >48h L1.5 hibernation, expired L2 purge, kernel/swap audit, auto-issue filing) + `discover_service_referenced_paths()` guard.
- **`V22-03` (Done):** Shipped `<15ms` fail-open live multi-owner lease hook (`hooks/siso-disk-lease-hook`) and 1-command `siso-disk install-agent` (Linux systemd + macOS LaunchAgents).
- **`V22-04` (Done):** Deployed public product page and flipped `github.com/siso-os/siso-disk-os` public under `gate.mode = enforce`.
