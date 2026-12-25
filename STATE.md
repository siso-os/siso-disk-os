# SISO Disk OS — Live State & Phase Tracker

## Current Phase
- **Who takes the machine (24 Dec)** One Mac mini had no idle processor for over an hour. The guard now takes a reading of processors and
  memory by job on every run (`siso-disk usage`, INV-42): an hourly backup held 4.6 of 10 processors, more than the 16 agents together. A
  scheduled job that does this becomes an issue, and moves to the slow processors where the policy says so. An update no longer resets
  the timers of a Mac that did not change: on one, the hourly reading had not run for four and a half hours.
- **A copy starts small (24 Dec)** 127 copies on one Mac held 10.3 GiB of tracked files of 16 KiB or more, 7.7 GiB of it duplicates, and
  the machine wrote and removed about 220 GiB in 34 hours. `siso-disk share` stores such a file once: by itself when Git makes
  a copy (`share --hook on`), and hourly for the others. A second copy of a 350 MiB checkout took 17 MiB on APFS and 9 of 283 MiB
  on Btrfs (INV-41). Not covered: `node_modules` at birth, and copies under T3's own folder.
- **A full disk gets cleaned, and problems get an owner (23 Dec)** On a Mac with 0.2 GiB free the guard was measuring: surveys of 13 to 30 minutes under a disk throttle, one after the other, and no clean-up starts meanwhile. Its alarm had rung at 3.9 GiB and stayed silent after that. Below the alarm's line it now runs without the throttle, surveys every six hours, cleans every hour and sweeps temporary folders every half hour. Finished transcripts lie compressed. Once a day the owner gets the issues that keep coming back (INV-38).
- **One gate for heavy jobs (22 Dec)** `siso-disk wait` stands in front of a test run and lets as many run at once as fit. Claims follow what a job really takes. `hooks/agent-shell.sh` calls it for an agent's tests and builds. Loaded on macOS server hosts; roll out to workstations via opt-in profile install. See [the operator guide](ops/RESOURCE-ENGINE.md#jobs-that-wait-for-room).
- **Processors (22 Dec)** `capacity` and `run` take `--cores`, learned per task class. Decided on idle and claimed processors, never on load. Installed. See [the operator guide](ops/RESOURCE-ENGINE.md#processors).
- **v3.0.0 (15 Dec)** Measured runs, per-tenant budget learning, five-minute growth attribution, numeric-only client heartbeats, dirty snapshots and verified L3 tiering. See [the operator guide](ops/RESOURCE-ENGINE.md). Test evidence is local. No fleet installation or cloud transfers are implied.

- **Phase 1 (Read-Only Core & Skill):** COMPLETE — pure Python 3.11+ stdlib + `sqlite3` CLI (`doctor`, `scan --fast` + mtime-cached full scan, `top`, `blame`, `dirty`, `plan`), zero-privilege Btrfs sysfs + macOS APFS + POSIX telemetry, `truncated`-safe `blame`, and `disk-os` global skill.
- **Phase 2A (Hardened Safety & Mutation Engine):** COMPLETE — host-compiled C11 syscall helper (`openat2`/`renameat2`/`statx` with `STATX_BTIME` & `safe-rmdir-beneath`), SQLite WAL multi-owner lease & write-ahead intent journal, atomic `UNDOING`/`PURGING` transition locks, 24h quarantine + `<10ms` `undo`, L1.5 `hibernate` (`git ls-files -z` + nested-repo pruning + systemd/LaunchAgent service-ref immunity), live-remote `gitleaks` GitHub `refs/archive/*`, Vault 2.0 Restic typed restore check.
- **Phase 2B (Vault 2.0 & Supervised Reclaim):** COMPLETE — zero-daemon per-tenant SSH forced command (`rclone serve restic --stdio --append-only` after Volume UUID check) verified with `--append-only` deletion rejection & byte-identical SHA-256 restore drills.
- **Phase 3 (v2.2 Autonomous Cleanup Agent Managing System & Public MIT Launch):** COMPLETE — fail-closed `siso-disk autopilot` (L1 caches, `>48h` L1.5 hibernation, expired 24h L2 purge, kernel/swap audit), `siso-disk optimize-audit` per-project storage kernel analyzer, `siso-disk issue` / `task` compounding trackers (`ops/ISSUES.jsonl`, `ops/SOLVED-ISSUES.md`, `ops/PROJECT-KERNELS.md`, `ops/TASKS.md`, `ops/RESEARCH-INDEX.md`), `<15ms` fail-open live lease hook (`hooks/siso-disk-lease-hook`), 1-command rebuildable multi-device bootstrap (`siso-disk install-agent --profile linux-workstation|mac-server|mac-client`), and public MIT launch at `github.com/siso-os/siso-disk-os`.
- **v2.5 (Agent-session scratch):** `ephemeral_roots` policy key + L1 session reaper in autopilot (INV-15). Live laptop 2026-12-07: 34 idle sessions reaped, 16 held, 14.5 GiB freed by df. Open next: exclusive-byte reporting (`OBS-02`), CoW SQLite dead extents (`KRN-04`), Docker build cache (`CTR-01`).

- **v2.6 (Mac mini storage audit, 11 Dec):** clone-aware `unique` (physical vs du bytes), content-verified `dedupe` (INV-16), git temp-pack garbage + browser code-sign clone reapers (INV-17), hourly below-floor `guard`, truncated sizes carried forward as `>=`, macOS self-match fix, workspace lane layout in profiles + `install-agent --merge-policy`. Mini before: 16 GiB free of 228; $HOME 206.9 GiB du = 163.4 GiB physical.

- **v2.7.1 (12 Dec)** `capacity` checks per-worker disk and RAM before dispatch. Replay uses the existing hourly history. Fleet reports signed free-space movement and host RAM, while local workloads see their cgroup. A floor breach stays visible while sparse rates learn. Profile-isolated staging and external-scan heartbeat fallback are covered on both platforms.

- **v2.8 (12 Dec)** `run` coordinates concurrent jobs on a host with kernel-held claims. Six racing callers with budgets for two admitted exactly two in a deterministic fixture on Linux and macOS. `capacity` sees live claims and replay ignores them.

- **v2.8.1 (12 Dec)** Applied hibernation uses two candidate inventories, one before and one inside the fence. The guard records per-stage elapsed time and signed movement on the root filesystem.

- **v2.9 (14 Dec)** Activity is per worktree (INV-26): shared `packed-refs`, `FETCH_HEAD` and `ORIG_HEAD` churn no longer keeps every sibling lane awake, and `hib_skip_reasons` are logged per run. Opt-in `l2_quarantine` (`l2_quarantine_idle_days`) holds idle L2 lanes whose HEAD is on a live remote, then purges with a scoped `git worktree prune`. New `scratch` stage (INV-24) and `tmp` stage (INV-25), with `siso-disk scratch [--apply]`, `scratch adopt --archive` and `tmp [--apply]`. The guard runs a tmp-only sweep at >=85% tmpfs on its own 15-minute cooldown; its timer is now every 15 minutes, and `install-agent --refresh-units` rewrites units only. Children of `primary_repo_roots` with a real `.git` are L0. Ephemeral sessions also hold on untracked files, stashes and detached or tagged commits. Doctor adds `tmpfs-full`, `tmpfs-high`, `var-tmp-stale`, `scratch-unbacked` and `units-stale`; `plan` counts idle lanes by worktree activity and excludes L0/L4. Proof: `tests/test_v29_lifecycle.py` (real git repos, sockets, FIFOs and mmaps), with 21 mutation controls each killed by its test.

- **v3.0.1 (22 Dec)** The scratch stage continues after the last entry it examined and wraps round (`iss_0051`). Before, it read the first 50 names every run; on one machine all 50 were held, so 615 other entries were never examined.
- **24 Dec** Work in copies of archived, public and push-blocked repositories is saved too (INV-40). Those were 26 of the 49 copies on two machines that no save covered.
- **24 Dec** `share.built` lets copies also share packages and build output (INV-41). Two web builds of one project were 88% the same bytes, 388 of 441 MB.
- **24 Dec** `share.folders` stores any large file in the work areas once, whatever its name or place (INV-41). With copies and builds shared already, one Mac still held 4.0 GiB of duplicates in scratch, temporary folders and copied Git packs. A first run took 3.5 minutes.
- **24 Dec** On macOS the whole-disk survey is a process of its own. Inside the guard it took over half an hour on a busy disk, and nothing was cleaned meanwhile.

## Verified Benchmarks
- `siso-disk doctor`: ~4–15ms on Linux Btrfs, ~165ms on macOS APFS, plus one second for the processor reading (zero `sudo`)
- `siso-disk scan --fast`: `<5s`, `<80 MB` RAM (hourly systemd `MemoryMax=384M`, `CPUQuota=35%`)
- `siso-disk scan` (full incremental): mtime-cached `worktree_cache` skips unchanged lanes in `0.05ms`
- Adversarial & regression suite: `agents/harness/disk-os/bin/check-all` covers real filesystems including loopback Btrfs, Restic restore, autopilot, lease hook, service-ref guard, and fleet bootstrap
