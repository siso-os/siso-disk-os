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

## Safety, Race-Condition & Security Lessons
- **`iss_0023` — 72 GiB of agent-session scratch hidden behind a sacred seat dir:** Declaring whole agent config dirs `L0` also froze their per-session `tmp/` scratch, and nothing else reaps it. Fixed with declared `ephemeral_roots` and a guarded L1 session reaper (idle by work files and dirs, no live process/lease/service, no sensitive file, every inner git repo clean and pushed, notes kept beside). Lesson: declare sacred at the narrowest real path; a coarse `L0` is a blind spot, not extra safety.
- **`iss_0024` — Empty fresh session looked idle:** File mtimes alone miss a just-created empty scratchpad. Directory mtimes outside dependency dirs count as activity. Test: `test_fresh_empty_session_is_kept`.
- **`iss_0003` — `git worktree remove` silently deletes ignored `.env`/DBs:** `git status --ignored=no` hides `.env*`. Fixed via exhaustive depth walk forcing any `.env*`/`.sqlite*`/`.db`/`.pem`/`.key` checkout to `L4` refusal.
- **`iss_0004` & `iss_0005` — L1.5 nested repos & quoted paths:** Fixed by pruning every nested `.git` (dir or file) and committed `160000` gitlink at its root, and parsing raw NUL-delimited `git ls-files -z` bytes.
- **`iss_0006` & `iss_0007` — Multi-owner lease clobber & undo/purge races:** Fixed with SQLite WAL `lease_owners` (token-only `settle`), monotonic generation fences, and `BEGIN IMMEDIATE` `claim_intent_transition` plus journaled 24h hold enforcement.
- **`iss_0008` — Symlink/mount TOCTOU in Python:** Fixed with compiled C11 `native/siso_fs_helper.c` (`SYS_openat2` `RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV`, `SYS_renameat2` `RENAME_NOREPLACE`, `SYS_statx`, anchored `safe-rmdir-beneath`).
- **`iss_0009` & `iss_0010` — GitHub & Vault 2.0 integrity:** Pinned `pushurl == fetchurl`, live-remote `gitleaks --exit-code 42`, fresh empty-repo fetch readback; zero-daemon SSH forced command checking external APFS Volume UUID before `rclone serve restic --stdio --append-only`.
- **`iss_0013` — Service-referenced "idle" worktrees:** An old checkout with ancient git mtime can still be executed by systemd units or macOS LaunchAgents. Fixed via `discover_service_referenced_paths()` + macOS `ps -axo args=` inspection enforced inside `mutator.py` and `autopilot.py`.
- **`iss_0015` & `iss_0016` — Tenant isolation & dirty-save protection:** Mixed-tenant desktop DBs remain strictly local (`L0`); hourly dirty-save writes `.bundle` + diffs to an isolated sibling directory safe from backup sweeps.
