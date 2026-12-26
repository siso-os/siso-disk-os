<p align="center">
  <a href="https://disk-os.sisolabs.space/"><img src="./assets/banner.webp" width="820" alt="SISO Disk OS: stops parallel coding agents from filling and wrecking your disk."></a>
</p>

# SISO Disk OS (`siso-disk`)

**Stops parallel coding agents from filling and wrecking your disk.** See what is filling it in milliseconds, free space without touching your work, and undo a cleanup for 24 hours.

**[Open in T3 Code](https://app.t3.codes/new?prompt=Set%20up%20Disk%20OS%20from%20the%20latest%20verified%20siso-os%2Fsiso-disk-os%20release.%20Follow%20setup%2FPLAYBOOK.md.%20Audit%20my%20disk%2C%20explain%20what%27s%20consuming%20space%2C%20tailor%20my%20local%20policy%2C%20preview%20cleanup%20and%20verify%20installation.%20Never%20enable%20automatic%20deletion%20without%20my%20consent.)** or copy this prompt into your coding agent.

```text
Set up Disk OS from the latest verified siso-os/siso-disk-os release. Follow setup/PLAYBOOK.md. Audit my disk, explain what's consuming space, tailor my local policy, preview cleanup and verify installation. Never enable automatic deletion without my consent.
```

The [setup playbook](setup/PLAYBOOK.md) starts with a disk audit. You choose which changes to allow.
Already installed? Run `siso-disk update --status` and follow the [upgrade guide](UPDATING.md).

![SISO Disk OS Live Terminal Demo](./assets/hero.svg)

**Fail-closed, kernel-native storage observability, multi-owner workspace leases, L1.5 build-dir hibernation, and proof-carrying archival for AI coding agent fleets.**

Zero external Python dependencies (Python 3.11+ stdlib + `sqlite3` + optional 260-line host-compiled Linux C syscall helper).

<!-- siso-bigger:start siso-disk-os. Written by bigger.py from bigger.json in SISO's platform repo. Edit it there, not here. -->
## The bigger picture

<a href="https://www.sisolabs.space/ecosystem/zoom/#siso-disk-os"><picture><source media="(max-width: 600px)" srcset="https://www.sisolabs.space/ecosystem/zoom/siso-disk-os-phone.svg"><img src="https://www.sisolabs.space/ecosystem/zoom/siso-disk-os.svg" width="820" alt="A slow zoom out from Disk OS, to the part of SISO it belongs to, to all seven parts, to every kind of business."></picture></a>

Agents are going to run a lot of the world's businesses. They'll need software that's right, tools they can trust, and somewhere to look things up. We build those parts, in the open where we can, and each one makes the others better. The aim: any business says how it works, and gets a system of its own.

| | Disk OS |
|---|---|
| **Where it fits** | One of eight tools in Agent Kit, which makes the agents good. |
| **Today** | Shows what's filling a disk in milliseconds, frees the space without touching your work, and can undo a cleanup for 24 hours. |
| **At 100 times the size** | A thousand agents share the same machines, and none of them can hurt another's work. |
| **The impossible job** | Computers that look after themselves, however many agents are using them. |

The last two rows are where we're heading, not what it does yet. [See how all the parts fit together](https://www.sisolabs.space/ecosystem/).
<!-- siso-bigger:end -->

---

## Why `siso-disk` Exists

Parallel AI coding agents (Claude Code, Codex, Gemini, T3 Code) quietly destroy workstation disks through 50+ worktrees, duplicate `node_modules`, Btrfs DUP metadata exhaustion, forgotten SQLite copies, and ignored `.env` files that raw `git worktree remove` silently deletes.

`siso-disk` replaces slow `du` walks and reckless `rm -rf` scripts with:
- **`<25ms` kernel-native health & growth attribution** (`doctor`, `top`, `blame`, `dirty`, `plan`)
- **L1.5 Workspace Hibernation** — sheds `git ls-files -z`-verified `node_modules` / `.next` / `dist` / `target` from idle lanes (**even dirty ones**) while leaving `.git`, edits, nested repos, and `.env*` untouched
- **Multi-owner SQLite WAL leases & crash-safe 24h quarantine** — `openat2` + `renameat2(RENAME_NOREPLACE)` atomic moves with `<10ms` `siso-disk undo <op_id>` and `<15ms` fail-open Claude/Codex `SessionStart`/`SessionEnd` lease hooks
- **Autonomous Cleanup Agent & Per-Project Storage Kernel Optimizer** — `siso-disk autopilot --apply`, `siso-disk optimize-audit`, compounding `issue`/`task` ledgers (`ops/`), and 1-command `siso-disk install-agent` across Linux (`systemd` with `MemoryMax`/`CPUQuota`) and macOS (`LaunchAgents`)
- **Proof-carrying off-host routing** — create-only same-repo GitHub `refs/archive/*` (live-remote `gitleaks` + empty-repo fetch readback) & zero-daemon `rclone serve restic --stdio --append-only` Vault offloads with byte-identical restore verification

## Disk OS 3.0

[Measure jobs, learn budgets and configure verified cold storage](ops/RESOURCE-ENGINE.md). The local-only Mac profile forbids off-host archives and emits integer-only heartbeats. Review a release with `siso-disk release-manifest --json`.

## Quickstart

```bash
# Before dispatch, supply per-worker peak costs. Values here are examples.
siso-disk capacity --jobs 3 --disk-gib 2 --ram-gib 1 --replay --json

# 1. Inspect filesystem & Btrfs/APFS metadata health and a one-second processor reading (zero sudo)
siso-disk doctor

# 2. Fast hourly scan (<5s, <80 MB RAM) or incremental mtime-cached full scan
siso-disk scan --fast
siso-disk scan

# 3. Query consumers, growth deltas, L4 blockers, and per-project storage kernels
siso-disk top --limit 15
siso-disk blame --since 24h
siso-disk scan --fast --whole   # the whole disk in one pass (Linux: the home folder); the guard does it hourly
siso-disk blame --since 3h      # every change in free space, and what it cannot explain
siso-disk dirty
siso-disk optimize-audit

# 4. Autonomous fail-closed cleanup & rebuildable fleet bootstrap
siso-disk autopilot              # dry-run preview
siso-disk autopilot --apply      # L1 caches (>24h) + L1.5 idle lanes (>48h) + expired L2 purge
siso-disk scratch                # scratch entries: proven-pushed, rescue-packed, or held (INV-24)
siso-disk scratch adopt <path> --archive   # keep an entry: move it to <house>/_data/archive/<date>-<slug>/
siso-disk tmp                    # /tmp and /var/tmp children: reap, rescue or hold (INV-25)
siso-disk install-agent --profile linux-workstation   # or mac-server | mac-client
siso-disk install-agent --profile linux-workstation --refresh-units   # rewrite stale units only

# 5. Compounding issues & tasks ledger
siso-disk issue list
siso-disk task list
```

## Run as many test jobs as fit

Put one line in front of a test run, a build or a type check:

```sh
siso-disk wait --pid $$ --task-class unit-tests
npm test
```

It waits until the job's memory and disk fit beside the other jobs that did the same, for at most 45 seconds, and
never stops anything: the shell goes on by itself. Jobs share processors, up to twice as many as there are. The claim
ends with the shell. The job claims 2 processors and 1 GiB until it has been measured once, and after that what it took.
To do this for every coding agent on a machine, load [`hooks/agent-shell.sh`](hooks/agent-shell.sh) in its shells.
See [Jobs that wait for room](ops/RESOURCE-ENGINE.md#jobs-that-wait-for-room).

## Plan a workload before it writes

Run `capacity` on the target, in the worker's memory scope, with `--path` pointing at the existing build directory.
Supply both peak **incremental** costs in GiB per concurrent worker. Without costs it only checks current headroom.
Use observed peaks from a representative build and include shared setup costs conservatively. This check does not reserve capacity.
Use `run` on the worker for the final check when dispatchers can overlap. For example, a batch of two test workers
with measured peaks of 0.2 GiB of disk and 0.6 GiB of RAM and one processor per worker can run as follows.
[Processors](ops/RESOURCE-ENGINE.md#processors) are optional. Without `--cores` they do not decide.

```sh
siso-disk run --path . --jobs 2 --disk-gib 0.2 --ram-gib 0.6 --cores 1 -- node --test --test-concurrency=2
```

`run` checks the whole batch and records its declared peaks under one lock before executing the command once.
It never reduces the command's own concurrency. The job count must match the command. A hold exits 3 without
launching. A started command receives its original arguments, streams and exit status, so a child can also exit 3.
Use `capacity --json` separately to inspect `active_jobs`, `claimed_disk_bytes`, `claimed_ram_bytes` and `claimed_cores`.

This is cooperative accounting for callers sharing one local user and state directory. Keep the inherited descriptor
open for the lifetime of the work. The kernel releases the claim when the last copy closes, including on a crash.
Programs closing all inherited descriptors release early. Detached children that keep a copy prolong the claim.
There is no daemon and no physical reservation. Unwrapped jobs can still consume capacity. Use one wrapper per
batch. Every claim counts against the sampled headroom even across volumes and memory groups. Without `--track` it
stays whole until the job ends, so memory the job already holds counts twice. Each of at most 128
concurrent batches uses a reusable 36-byte record with worker count, disk, RAM and floor. The file's modified time
carries the processors, so versions installed side by side read the same record. No arguments or paths
are recorded. Replay only considers historical host samples.

| Decision | Exit | Caller action |
|---|---|---|
| `ready` | 0 | The requested batch fits the sampled budgets. |
| `reduce` | 3 | Retry with at most `data.jobs_fit` workers. |
| `defer` | 3 | No slot fits or a pressure signal is active. Check `data.reasons`. |
| `unknown` | 3 | Check the path, or the memory or processor probe. Do not start a job on missing evidence. |
| Invalid input | 2 | Correct the request. |

The default disk floor follows the installed profile. Use `--profile` for a portable check, or `--floor` to model a specific
reserve. Free space comes from the target filesystem. Estimates of VM trim, clone savings and swap release never buy slots.
Keep 10% RAM available at both host and effective worker limits. Linux reads MemAvailable, visible cgroup v2 limits and
memory PSI. macOS estimates available RAM from free and inactive pages. OS pressure is an independent stop signal.
This is a budget check. Quotas, physical block allocation, I/O throughput and concurrent writers can also limit work.

`--replay` counts observed samples on this machine's **root disk and host RAM** over seven days, using today's request and
floor. It does not reconstruct a worker's cgroup, other mounts, missing hours or actual job outcomes. Old disk-only samples
can prove a disk breach but never a successful fit. Nothing is transmitted. [Fleet setup](ops/FLEET-BOOTSTRAP.md) explains rollout.

Use `autopilot` for a preview. Its logical size is the sum of candidate file sizes. Only applied runs report
`net_free_bytes`, the signed change in free space over the run, including unrelated writes. The fleet uses this same
measure over the last 24 hours. A missing measurement is unknown. Under RAM pressure automatic dedupe waits until
the next cycle. Disk OS never kills your processes to release memory. One system process is the exception, and only
when the policy says so:

macOS's file watcher, `fseventsd`, can grow to gigabytes on a Mac where many files change, and it never shrinks. With
`"file_watcher_limit_gib": 3` the guard restarts it above 3 GiB, at most every three hours. That needs one line in
sudoers: `you ALL=(root) NOPASSWD: /usr/bin/killall -TERM fseventsd`. Programs already running then miss file changes: Node
ones until they watch one more file or folder, others may need a restart.

A clean-up also merges small git packs where git's own tidying is off (`gc.auto=0`) and 50 or more have piled up.
Partial clones pile them up fast: asked about a commit it lacks, git downloads that commit's whole history again. A
script that asks about many commits should set `GIT_NO_LAZY_FETCH=1`. Preview with `siso-disk git-garbage`.

Three more settings keep a machine from filling up again. All are off until the policy names them:

- `"aim_gib": 50`: below this much free space, finished working copies go after a third of their quiet hours. The floor
  stays lower, because it is also what holds new jobs back.
- `"thin_clones": ["~/repos/big"]`: once a week, files of 100 KB or more that nothing here uses any more leave a partial
  clone, if its remote is proven to hold them. Git downloads one again when asked. Preview with `siso-disk git-garbage`.
- `"compress_folders": ["/opt/homebrew/Cellar"]` (macOS): each night, new files of installed programs are stored
  compressed. Programs read them as before, on about a third of the disk. Preview with `siso-disk compress`. To undo it:
  `ditto --nohfsCompression <folder> <new folder>`, then swap the two.

The `phases` object in a maintenance summary reports elapsed milliseconds and signed root free-space movement per
stage. Use these observations to identify expensive stages. Concurrent writes count toward the movement, so it cannot
establish which process caused a change. A missing sample makes the two neighbouring changes unknown.
Previews only report time. Worktree eligibility is checked before and after fencing, including the minimum size.

## Estate move guard

`siso-disk move-guard PATH` (read-only; exit 0 `MOVE-OK`, exit 4 `DO-NOT-MOVE`) refuses a folder that
`factory/DECISIONS.md` (sisodias/siso-omarchy) names by path or folder name, or that holds the git store of a worktree
living elsewhere (a `.git` file under `~/SISO_Workspace/_data/worktrees` or `~/Projects` whose `gitdir:` points in).
`offload`, `quarantine` and `scratch adopt` call it before they move anything. On 16 Dec 2026 a move of
`siso/mini-runtime-20261018`, pinned by DECISIONS rows 21 and 126 and the store of 5 live worktrees, broke them until
the rollback. With no readable DECISIONS.md (`SISO_MOVE_GUARD_DECISIONS`, the repo's own, the Mini's
`~/.local/share/siso-os-live` copy, `~/Projects/siso-os`, `~/Projects/siso-omarchy`) it refuses every move.

## Safety Invariants & Verification

Every safety invariant ([`INVARIANTS.md`](./INVARIANTS.md), `INV-01`–`INV-23`) is backed by real-filesystem adversarial tests (including loopback Btrfs subvolumes, `openat2` symlink/TOCTOU refusal, crash reconciliation, live `gitleaks` history scanning, and byte-identical Restic restore drills):

```bash
python3 -m unittest discover -s tests
```

See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for module boundaries and [`ITERATION-PLAYBOOK.md`](./ITERATION-PLAYBOOK.md) for the multi-model adversarial iteration workflow.

## License

MIT — see [`LICENSE`](./LICENSE).

<!-- siso-os:ask -->
---

Want this set up for your business? [Talk to us](https://www.sisolabs.space/book-demo/?for=software&from=siso-disk-os)
<!-- /siso-os:ask -->
