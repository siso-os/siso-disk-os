# Per-Project Storage Kernel Optimization Playbook

Cleaning up disk bloat after the fact is half the job. The real leverage is **optimizing the storage kernel of every project** so multi-agent worktrees stop generating 10–30 GiB/day in the first place.

Run `siso-disk optimize-audit` to detect these multipliers automatically on any machine.

---

## 1. JavaScript / TypeScript (`pnpm`, `npm`, `Next.js`, `Turborepo`)
- **Problem:** Multiple `pnpm` stores on the same SSD break hardlinks and duplicate `node_modules` across every worktree (6–14 GiB wasted). Unbounded `.next/cache` and `.turbo` grow 1–3 GiB per active branch.
- **Kernel Fix:**
  1. Pin **one `store-dir` per filesystem/subvolume** in `~/.npmrc` / workspace `.npmrc` so `pnpm` hardlinks/reflinks `node_modules` in O(1) disk bytes across all sibling worktrees on the same subvolume.
  2. Never delete a live `.pnpm-store` while worktrees hold hardlinks into it (`nlink > 1`); use `pnpm store prune` instead.
  3. Let `siso-disk autopilot` L1.5-hibernate `node_modules`, `.next`, `dist`, and `.turbo` on `>48h` idle lanes (80–95% instant reclaim; `pnpm install` restores from the shared CAS store in seconds).
  4. Avoid `npm` inside pnpm monorepos (`~/.npm` duplicates tarballs separately).

## 2. Rust (`cargo` / `target/`)
- **Problem:** Each git worktree builds its own `target/` (2–10 GiB per lane).
- **Kernel Fix:**
  1. Set a shared `CARGO_TARGET_DIR` per tenant pool or enable `RUSTC_WRAPPER=sccache` with a bounded cache cap (`SCCACHE_CACHE_SIZE="8G"`).
  2. Keep `target` in `hibernation_dirs` so idle lanes automatically shed multi-GB build outputs after 48h.

## 3. Python (`uv`, `.venv`, `__pycache__`)
- **Problem:** Separate virtualenvs per worktree duplicate wheel bytes (`torch`, `playwright`, `numpy`).
- **Kernel Fix:**
  1. Prefer `uv` with `UV_LINK_MODE=clone` (APFS/Btrfs copy-on-write) or `hardlink` backed by one shared `~/.cache/uv` per filesystem.
  2. Periodically run `uv cache prune --ci`.

## 4. Browser & Test Runners (`Playwright`, `Puppeteer`, `Chromium`)
- **Problem:** Uncapped temp browser profiles (`puppeteer_dev_chrome_profile-*`, `playwright_*`) and multiple Chromium revisions accumulate GBs and thousands of inodes.
- **Kernel Fix:**
  1. Pin one Playwright version across workspace packages so `ms-playwright` doesn't hold 4 redundant Chromium binaries.
  2. Always write ephemeral test profiles under declared L1 cache roots (`>24h` auto-pruned by `siso-disk autopilot`).

## 5. Local SQLite Databases (`WAL` & Freelist)
- **Problem:** High-churn SQLite DBs (`>1 write/sec`) accumulate gigabytes of dead pages and stall `.backup` loops; CoW filesystems amplify random 4 KiB page writes into metadata bloat.
- **Kernel Fix:**
  1. Enable `PRAGMA auto_vacuum=INCREMENTAL;` on new DBs and enforce retention windows on append-only telemetry/log tables.
  2. Compact large DBs strictly locally via `VACUUM INTO` during app maintenance windows — **never** ship mixed-tenant DBs off-machine.
  3. Set `nodatacow` (`chattr +C`) ONLY on empty directories *before* creating high-churn DB files (it is a no-op on existing non-empty files).

## 6. Filesystem Kernels (Linux Btrfs & macOS APFS)
- **Linux Btrfs:**
  - Persist `dynamic_reclaim=1` via `/etc/tmpfiles.d/siso-btrfs-reclaim.conf` so empty block groups auto-return to the unallocated pool.
  - Place high-churn worktree pools and scratch on **unsnapshotted** subvolumes so Snapper never pins deleted `node_modules`/CI artifacts for days.
  - Never run blind `-dusage=0/5/15` balances when all chunks are `>=30%` used; use stepped `-dusage=50→80 -dlimit=4..12`, and only compact DUP metadata (`-musage=50→65`) when `unallocated >= 12 GiB`.
- **macOS APFS:**
  - Monitor `/System/Volumes/VM/swapfile*` alongside `df -h /` — RAM overcommit eats APFS free space silently via dynamic swapfiles.
  - Keep APFS local Time Machine snapshots thin (`tmutil listlocalsnapshots /`) and keep at least `25 GiB` free headroom on build servers.
  - Enforce `discover_service_referenced_paths()` so `LaunchAgents` pointing into old checkouts are never disturbed.

## 7. Deploy & Release Snapshots (`src.prev-<sha>`, `releases/*`)
- **Problem (seen on a client build server, 5 Dec 2026):** a demo deploy moved the live tree aside to `src.prev-<sha>` on every release and never pruned it: 63 full source trees. Pruning them took free space from 8 to 20 GB.
- **Kernel Fix:**
  1. **Never auto-delete `src.prev-*` (or any release snapshot) inside a deploy dir.** Pruning belongs to the deploy script, which knows which one is the rollback target. The steward only flags (`KRN-04`).
  2. **mtime lies here:** `rsync -a` keeps the tree's times, so a snapshot's mtime says when its code was built, not when it was swapped out. Never rank snapshots by mtime. Keep the one the deploy just moved aside, by its recorded name.
  3. Rollback must not guess: when more than one snapshot exists, it refuses rather than picking `ls | head -1`.
  4. In production deploy dirs, the single `src.prev-*` is rollback's only step back: L0.

## 8. VMs on Build Servers (`lima`/`vz` raw images)
- **Problem:** VM disk images are sparse, so the host pays for what the guest has *ever* written unless the guest trims. VM RAM costs more than its size on macOS (a 6 GiB `vz` guest held 9.5 GiB host RSS), and RAM overcommit lands in swap files on the same disk as the floor.
- **Kernel Fix:**
  1. Reclaim **without a restart**: `sudo fstrim -av` in the guest (or mount scratch with `discard`). On `vz` the trim reaches the host image (a 13 GiB return was measured on one Mac mini). Measure the host image with `du -k <instance>/disk` and `df` before and after; the gap between the host image and the guest's `df` used is the most you can get back. Run it in the quietest window, because it is an I/O burst.
  2. Docker build cache inside a VM: `docker builder prune --reserved-space <N>gb`. `--filter until=24h` frees nothing when entries are reused. Never `system prune -a` or volume prunes on a VM that serves production.
  3. Size guest RAM from measured host RSS, not the nominal number; keep `host_total - vm_rss >= wired + 3 GiB`.
  4. Put the VM directory (`~/.lima`) in `sacred_paths`: the host cleaner never edits a guest image. Anything that stops the VM is a production outage and is scheduled by the VM's owner.

## 9. Names and Sizes That Lie
- **A directory called `logs/` can hold code.** On a client build server, the release scripts lived in `builder/logs/`. `siso-disk` never classifies by directory name outside declared `cache_paths`; an undeclared `logs/` is L4 Hold (`tests/test_v24_fleet_states.py::test_dir_named_logs_is_not_prunable`).
- **`du` over-counts APFS/Btrfs clones.** Lanes whose `node_modules` are `cp -c` / reflink clones of one base show their full size each in `du`. Measure what a lane costs by the change in `df`, never `du`.
- **Anything every lane is cloned from is L0:** the base `node_modules` and the bare mirror that is every builder's origin. Removing either breaks lane creation.
- **Headless Chrome `code_sign_clone` (macOS):** each headless Chrome launch clones the app bundle under `$(getconf DARWIN_USER_TEMP_DIR)../X/com.google.Chrome.code_sign_clone`, and killed runs never clean up (716 dirs, 2.5 GB on one builder). The `mac-client`/`mac-server` profiles declare it as an L1 cache: children older than 24 h are pruned, and live-process paths are skipped. A clone keeps the app's original mtime, which is why the live-process guard is mandatory here.
