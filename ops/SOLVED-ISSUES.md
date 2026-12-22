# Solved Issues & Compounding Postmortems

Every bug, red-team catch, and production incident solved in **SISO Disk OS** is recorded here AND in machine-readable [ISSUES.jsonl](./ISSUES.jsonl) with its permanent regression test.

**Compounding Rule:** Whenever a cleanup run, user report, or red-team audit surfaces a new failure mode:
1. Open a tracked issue (`siso-disk issue open --title ...`).
2. Fix the root cause and add a real-FS adversarial regression test.
3. Mark solved (`siso-disk issue solve <id> --resolution ... --test ...`) and append the universal lesson to `ops/ISSUES.jsonl` + this file.

## Kernel & Filesystem Lessons
- **`iss_0001` — Btrfs `2 MiB` unallocated ENOSPC cliff despite `15 GiB` `df` free:** All block groups sat `>=30%` used, so naive `-dusage=0/5/15` moved 0 chunks. Fixed via stepped `-dusage=50→85 -dlimit` ladder, metadata balance only when `unallocated >= 12 GiB`, and persistent `dynamic_reclaim=1`.
- **`iss_0002` — Btrfs sysfs `devices/*/size` unit trap:** Linux exposes device size in **512-byte sectors** while `allocation/*/total_bytes` is in bytes (multiply by profile ratio `dup=2.0`). Verified exact byte match against `btrfs filesystem usage -b`.
- **`iss_0012` — Hourly scan `2.5 GiB` cgroup RAM / `2m21s` CPU spike:** Spawning 4 concurrent `git status` + `git ls-files` passes over 251 unchanged worktrees every hour thrashed page cache. Fixed with `--fast` hourly mode (`<5s`, `<80 MB` RAM), SQLite `worktree_cache` keyed by `(root, .git/index, HEAD)` mtimes, shallow build-dir precheck before `git ls-files`, and systemd `MemoryMax`/`CPUQuota` hard caps.
- **`iss_0014` — macOS APFS swapfile headroom swings:** RAM overcommit writes `1 GiB` swapfiles in `/System/Volumes/VM/`, dropping APFS free space rapidly during heavy browser/test runs. `optimize-audit` now explicitly tracks macOS VM swap pressure separately from persistent disk growth.

- **`iss_0017` — Fleet heartbeat reported 0 worktrees / 0 GiB DBs as "All clear":** `_read_latest_scan_metrics` queried `sqlite_dbs` and `worktrees.mtime_ns`, which the scanner never creates, and swallowed `sqlite3.Error` as zeros, so a 9.3 GiB DB and 252 lanes (47 idle) were invisible. The below-floor CRITICAL check also ranked under the big-DB hint. Fixed: queries `watched_dbs` + `worktree_cache` mtimes, unreadable fields are `null` and render "unknown", below-floor is checked first. Test: `tests/test_v24_heartbeat_truth.py` builds the index with `scanner.init_db`, so schema drift on either side fails CI.

- **`iss_0032` / `iss_0025` — du counts every clone:** On one Mac (11 Dec) 27 of 31 lanes of a repo shared one APFS copy of `node_modules`; du, `top` and the scouts called it 54 GiB, about 8 GiB was real. `siso-disk unique` keys files by first physical extent (`F_LOG2PHYS_EXT` / `FIEMAP`). Lesson: rank by physical bytes, prove reclaim by the df delta.
- **`iss_0034` — git temp-pack garbage:** aborted fetches left 4.09 GiB of `tmp_pack_*` in one repo. Git calls it garbage but only `git prune` (two weeks) removes it. Reaped after 24h with no open fd (INV-17).
- **`iss_0033` — npm-ci lanes duplicate shared deps:** content-verified dedupe into clones (INV-16).
- **`iss_0030` — truncated walks shown as real sizes:** carried forward, printed as `>=`.
- **`iss_0036` — Kernel-stamped xattrs are not identity:** macOS stamps `com.apple.provenance` (which app wrote the file) on everything and refuses to change it, so an exact-xattr gate never matches across lanes installed by different processes. Compare only attributes that describe the file; list the stamp in `dedupe.IGNORED_XATTRS`.

## Safety, Race-Condition & Security Lessons
- **`iss_0051`** Hibernation selected an ignored directory symlink for removal. Prune links before matching build names. A fresh walk can follow a linked starting directory even with `followlinks=False`. Keep descriptor-based refusal at deletion.
- **`iss_0028` — macOS guard matched its own argv:** `siso-disk quarantine /abs/lane` named the lane in `ps`, so every mutation by absolute path was refused. The caller's own process chain is excluded; any other process naming the path still blocks.
- **`iss_0029` — whole-workspace sacred froze ~44 GiB of lanes:** lanes now get a lifecycle from the discovered layout, `main`/`live` stay L0, client-walled workspaces stay whole-L0. `--merge-policy` adds, never removes.
- **`iss_0031` — no below-floor escalation:** hourly `guard` runs an escalated cycle under the floor, with cooldown and one deduped issue.
- **`iss_0035` — browser code-sign clones unprunable:** nested framework symlinks are allowed for `*.code_sign_clone` roots only; a running browser's own clone is kept.
- **`iss_0023` — 72 GiB of agent-session scratch hidden behind a sacred seat dir:** Declaring whole agent config dirs `L0` also froze their per-session `tmp/` scratch, and nothing else reaps it. Fixed with declared `ephemeral_roots` and a guarded L1 session reaper (idle by work files and dirs, no live process/lease/service, no sensitive file, every inner git repo clean and pushed, notes kept beside). Lesson: declare sacred at the narrowest real path; a coarse `L0` is a blind spot, not extra safety.
- **`iss_0024` — Empty fresh session looked idle:** File mtimes alone miss a just-created empty scratchpad. Directory mtimes outside dependency dirs count as activity. Test: `test_fresh_empty_session_is_kept`.
- **`iss_0003` — `git worktree remove` silently deletes ignored `.env`/DBs:** `git status --ignored=no` hides `.env*`. Fixed via exhaustive depth walk forcing any `.env*`/`.sqlite*`/`.db`/`.pem`/`.key` checkout to `L4` refusal.
- **`iss_0004` & `iss_0005` — L1.5 nested repos & quoted paths:** Fixed by pruning every nested `.git` (dir or file) and committed `160000` gitlink at its root, and parsing raw NUL-delimited `git ls-files -z` bytes.
- **`iss_0006` & `iss_0007` — Multi-owner lease clobber & undo/purge races:** Fixed with SQLite WAL `lease_owners` (token-only `settle`), monotonic generation fences, and `BEGIN IMMEDIATE` `claim_intent_transition` plus journaled 24h hold enforcement.
- **`iss_0008` — Symlink/mount TOCTOU in Python:** Fixed with compiled C11 `native/siso_fs_helper.c` (`SYS_openat2` `RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV`, `SYS_renameat2` `RENAME_NOREPLACE`, `SYS_statx`, anchored `safe-rmdir-beneath`).
- **`iss_0009` & `iss_0010` — GitHub & Vault 2.0 integrity:** Pinned `pushurl == fetchurl`, live-remote `gitleaks --exit-code 42`, fresh empty-repo fetch readback; zero-daemon SSH forced command checking external APFS Volume UUID before `rclone serve restic --stdio --append-only`.
- **`iss_0013` — Service-referenced "idle" worktrees:** An old checkout with ancient git mtime can still be executed by systemd units or macOS LaunchAgents. Fixed via `discover_service_referenced_paths()` + macOS `ps -axo args=` inspection enforced inside `mutator.py` and `autopilot.py`.
- **`iss_0015` & `iss_0016` — Tenant isolation & dirty-save protection:** Mixed-tenant desktop DBs remain strictly local (`L0`); hourly dirty-save writes `.bundle` + diffs to an isolated sibling directory safe from backup sweeps.

## Workload budgets and measured recovery

- **`iss_0037`** One applied window had 173.43 GiB logical and only +0.26 GiB net free. Count unique applied df windows once, retain signed losses and unknown measurements. See `tests/test_v27_receipts.py`.
- **`iss_0038`** A process on a 15.3 GiB host had a 6 GiB limit. A Mac pressure level was reported as bytes. Bound each workload by host and cgroup headroom. Keep platform pressure separate from available bytes. See `tests/test_v27_memory.py`.
- **`iss_0039`** Hourly scans advanced while the last local heartbeat aged past 63 hours. Refresh on the existing hourly guard when the external scan owns the index. Apply profile floors consistently. See `tests/test_v27_guard.py`.
- **`iss_0040`** Staging the Linux VPS profile on a Mac generated a client autopilot and could replace live metadata. Render the target scheduler under a separate staging root and refuse mismatched live installs. See `tests/test_v27_guard.py`.
- **`iss_0041`** A host below its floor displayed 56.53 GiB/day from five readings. A floor breach now remains visible while each rate learns from usable pairs. See `tests/test_v24_fleet_states.py`.
- **`iss_0042`** Independent preflights could approve the same remaining capacity. `run` serializes the decision and claim, and releases by descriptor lifetime. See `tests/test_v28_claims.py`.
- **`iss_0043`** Automatic hibernation walked the candidate tree three times. Checking the size threshold inside both required inventories removes the extra preview. See `tests/test_v22_autopilot_fleet.py` for pass counts, rollback and signed timing windows.
- **`iss_0045`** A killed `git repack` leaves `objects/pack/.tmp-<pid>-pack-*`, not `tmp_pack_*`, and git only cleans temp files carrying its own pid. 28 files (368.9 MiB) sat in a gc-protected CI mirror while `git-garbage` reported 0 B. Match git's exact repack temp name and reap it only once that pid is gone. See `tests/test_v26_mini_storage.py`.
- **`iss_0046`** Lane activity read the repo-wide `packed-refs`, so one lane's fetch or gc made every sibling look active and none ever hibernated. Read only per-worktree signals and log `hib_skip_reasons` per run. See `tests/test_v29_lifecycle.py`.
- **`iss_0047`** `/tmp` is RAM, and nothing watched it. Add tmpfs health to doctor and pressure, and a guarded tmp sweep that rescues unknown content before deletion and holds anything it cannot prove. See `tests/test_v29_lifecycle.py`.
- **`iss_0048`** Mac memory probes failed under scheduler PATH. Use absolute system paths, preserve partial named fields, query pressure separately and report per-probe errors. Covered by `tests/test_v30_engine.py::PlatformTests::test_stripped_path_and_diagnostics`.
- **`iss_0049`** Darwin quarantine attempted a Linux syscall helper. Pin no-follow directory descriptors and require renameatx_np with RENAME_EXCL. Covered by `tests/test_v30_engine.py::PlatformTests::test_darwin_rename_quarantine_undo_and_collisions`.
- **`iss_0050`** Outer workspace captured nested rescue packs. Select the nearest workspace ancestor for rescue and dirty-save lookup. Covered by `tests/test_v29_lifecycle.py::ScratchTests::test_rescues_stay_in_their_own_house`.
- **`iss_0051`** A capped sweep that always starts at the first name stops working once those entries are all held. Keep a cursor for real runs and wrap round; a dry run never moves it. Covered by `tests/test_v29_lifecycle.py::ScratchTests::test_held_entries_never_hide_the_rest_of_scratch`.
