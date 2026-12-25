# Disk OS 3.0 operator guide

## Measure and learn

```sh
siso-disk release-manifest --json
siso-disk run --track --task-class build --disk-gib 2 --ram-gib 1 --cores 2 -- make
siso-disk learn --json
siso-disk learn --apply --json
siso-disk capacity --task-class build --json
siso-disk fingerprint --json
```

The release manifest hashes the executable files, hooks, native source and Python modules. Installation keeps a copy with the source commit. A changed installed payload fails verification. The claim ABI stays at 1. Ordinary execution still uses exec. Set `SISO_DISK_TRACK=1` for measured supervision. The child inherits the claim. Normal exit codes pass through and signal exits use 128 plus the signal number.

Each host and policy tenant gets its own private `resource.sqlite` beneath the local state directory. Set `tenant` in each private policy and select that policy for the work. Keep state on local storage. The WAL retention limit is 64 MiB. Older observations thin out near the 256 MiB database limit. Interaction rows contain local paths, never command arguments. They stay on the host. Disk and swap observations include concurrent activity on the measured filesystem and host. Child RSS includes the wait4 high-water mark. Missing counters remain unknown.

Learning groups by tenant, profile, repository, task class and lockfile digest. A linked worktree shares its common Git directory identity with siblings. The updater weighs new observations at 20%, keeps the last 512 observations for p95 and covers fresh peaks immediately. A reduction requires 30 samples and seven days since the last cut or the first sample. Each reduction is at most 5%. An explicit per-job request and the host reserve remain lower bounds. Running `learn` again without fresh samples has no effect. No policy classes or permissions change.

The installer schedules five-minute samples except on the observe-only VPS. The first sample or a gap over ten minutes establishes a baseline. The detector subtracts measured net allocations and adds signed releases to the drop in free bytes. Signatures describe correlated growth, never deletion authority. Snapshot evidence counts snapshots. The other counters use bytes. Truncated walks remain unknown. The database counts repeated signatures without re-emitting them.

Each applied disposition window records logical bytes, estimated exclusive bytes and signed change in free bytes separately. An operation without extent evidence credits zero estimated exclusive bytes. First-extent mapping can miss sharing outside the measured tree. Use the signed observation for recovery reports. A negative value means free space fell.

### Where free space went (macOS)

`guard --apply` takes a snapshot of the whole disk when the newest is an hour old, so no separate scan job is needed. `siso-disk scan --fast --whole` takes one by hand. When two guards run at once, only one takes it. With none for three hours, the guard opens an issue that holds the last error, and the next snapshot closes it.

One pass covers the data volume. VM disks count what they hold, not what they promise, and a clone or a second hard link adds nothing. Swap and the other volumes come from `diskutil`. Files that are deleted but still open have rows of their own. Folders under 64 MiB are added to the one above them.

`siso-disk blame --since 3h` compares two such snapshots. Its changes, the line "not explained" and the change in free space always add up to zero. "Not explained" is space on the volume in no folder that could be read. The disk moves while it is measured, so free space is the mean of a reading before the pass and one after.

- The pass takes about a minute of processor time and 90 MB of memory for five million files. At the guard's low priority on a busy Mac it has taken eleven minutes.
- It runs best with Full Disk Access, as the installed guard has. Without it, folders that macOS asks about, such as Downloads, are left out and never opened. A folder that only one of the two snapshots could read is not reported as growth.
- Every snapshot is kept for two weeks, then the last of each day.
- Linux keeps the bounded scan.

### When the disk is short and nothing is left to free

Once an hour the guard removes finished working copies, whatever the free space is. Below the floor a copy waits a third of its usual quiet hours, because the proof on the remote keeps the work safe, not the wait. It does this before the snapshot, which can take long on a crowded machine, and goes on while each round of five minutes still removes something and leaves copies unseen. When free space falls under the floor or the alarm line during the snapshot, the snapshot stops and the guard cleans again at once. The policy switches it on:

```json
"finished_copies": {
  "landed_hours": 6, "joined_hours": 24, "pushed_hours": 48,
  "rebuilt": [".out"], "more_roots": ["~/scratch"],
  "open_sessions": {"db": "~/app/state.sqlite", "query": "SELECT folder FROM sessions WHERE closed_at IS NULL"}
}
```

It looks in `worktree_roots`, in `more_roots` and among the whole clones in `primary_repo_roots`, which themselves always stay. Nothing else in Disk OS removes a working copy because its work is done: `siso-disk duplicate-repos` only lists.

A copy goes when its remote lists its commit, nothing in it is unsaved and nobody uses it. It has to be idle for `landed_hours` once the work is in the default branch or its branch is gone from the remote, and for `pushed_hours` before that. `joined_hours` is for work that another branch on the remote has already taken in and gone on from, as when several branches are joined into one before they land. Without `pushed_hours` and `joined_hours`, only landed work goes. `rebuilt` names ignored folders a build makes again. `siso-disk finished` says which would go and why each other one stays. `siso-disk undo OP_ID` checks a removed copy out again.

Work that is not on GitHub would keep its copy here for ever. With `"saved_hours": 72` the guard sends it there once an hour: `siso-disk save` shows which copies need it, `--apply` does it. Unsaved files and unpushed commits go to a hidden ref of the repository's own origin when that is private. For a public one, `"save_to": {"owner/name": "https://github.com/owner/private-one.git"}` names a private place, and without it nothing is sent. `"owner/*"` names one for every public repository of that owner. Name an archived repository in full: GitHub refuses pushes to it, even when it is private. The copy is left as it is. After 72 quiet hours it may go like any other, and `undo` brings the unsaved files back too. A copy with private files, data or a file over 25 MB stays. What could not be saved is listed in one open issue.

`"alarm": {"below_gib": 25, "command": ["notify-owner"]}` tells one person when free space is still under the line after the guard's clean-up. The text comes on standard input. It is sent once, and again only after free space has been 5 GiB above the line.

Below the floor, the guard runs an emergency clean-up. It skips that when the last one freed under 256 MiB and less than 1 GiB more has become old enough to touch since. The whole-disk snapshots say so: folders whose last write has just passed the age limit, and what the others gained. It then writes on the open low-space issue who holds the disk: the biggest, and what grew most in three hours, with owners. A clean-up still runs every 12 hours while the disk is short, because a small part of a busy folder can go quiet unseen. A missing snapshot, an error in the last run, or a dedupe that was put off and could now run always means a clean-up runs.

Owners come from the policy file, `"owners": {"~/path": "name"}` or `{"~/path": {"owner": "name", "limit_gib": 5}}`, where the deepest entry wins. Without one, whoever leased the folder is named. After each whole-disk snapshot, a folder over its limit opens an issue, and so does a folder over 2 GiB without an owner or a limit. Each closes by itself once that is put right. An emergency clean-up leaves the audit to the daily run, because the audit frees nothing. The same holds for the guard's "still below the floor" issue, once free space is back above it, and for duplicate clones and unprotected git repositories, once the daily audit has looked at every one and no longer finds them. An issue seen again carries the numbers of now in its title.

## Processors

- `--cores N` says how many processors each job uses, 0.1 and up. `capacity` answers on it and `run` holds it until the job ends.
- A job starts when its processors fit in the total less what running jobs hold, and one processor is idle right now. A job that asks for less than one needs only that much idle.
- The reasons for a no are `cpu-budget` (promised to running jobs), `cpu-busy` (in use, by anyone) and `cpu-unknown` (the reading failed).
- Idle is measured over one second. It is a snapshot, so two jobs starting in the same second can both see the same idle processor. The total still holds.
- The load average is shown in `pressure` and `doctor` and never decides. It counts waiting jobs, and can be high while processors sit idle.
- Without `--cores`, what was learned for `--task-class` applies. Without that either, processors do not decide, and the job's use shows only as less idle.
- A tracked run is read after a second, and then less and less often, up to every ten seconds. What counts is the level it stayed under for 95% of the time, and the highest of the last five runs. Failed runs count only when fewer than five have passed. No `--apply` is needed, and `learn` lists it under `cores`. Runs under ten seconds, and runs measured by an older version, count with their average.
- A tracked job's claim follows it. Memory it already holds shows in the machine's own readings, so only the rest stays claimed. When the job ends, nothing does, even if it leaves something running. Without `--track` the whole claim stays until that ends too.
- A stated `--cores` always wins. State it for work in virtual machines or in databases started as daemons: that runs outside the job's own processes and is never measured.
- Older installed versions keep working beside this one. They ignore the processors in a claim, and their own claims carry none.

## Who used the machine

```bash
siso-disk usage --hours 24
```

prints each job's share of the processors, its highest reading and its memory. The guard takes a reading on every run and keeps 14 days, on this
machine only. A job is a launchd label or a systemd unit, or else the program at the top of the line. To let a scheduled job make room
by itself when nine tenths of a Mac is in use, name it in the policy:

```json
"processors": {"lower": ["com.example.backup-hourly"], "most": 3}
```

From `most` processors on, its processes move to the slow processors until they end. Services and agents are never moved.

## Jobs that wait for room

`siso-disk wait --pid $$ --task-class NAME` belongs in front of a test run, a build or a type check in a shell. It returns when there is room, and the shell goes on.

- A job starts when its memory and disk fit beside what the others claim, and all claims together stay within twice the processors there are. With no other job working it starts at once.
- `"job_cores": 5` in `~/.config/siso-disk/policy.json` says how many processors jobs share, where something else always needs the others. On a Mac mini with ten, a virtual machine keeps five busy.
- A Mac that hosts a virtual machine reports short memory most of the day. Jobs may still claim 4 GiB together, unless macOS says the shortage is critical.
- After 45 seconds it starts in any case. Two in three of the test commands our coding agents ran on 22 December had two minutes in all, so a longer wait would have cut them off.
- A watcher holds the claim until process `$$` ends. It lowers the claim by the memory the job holds. Once the job has run as long as it usually does, it claims only what it uses, so a server started this way does not block the rest.
- What the job took is what it claims next time: the most of its last five runs. A job that is usually over in five seconds never waits.
- With `--task-class -` the name is a hash of standard input, so a shell can pass the command line itself. The text is not kept.
- Export `SISO_DISK_JOB=$$` afterwards. Whatever the job starts then knows that it already has its place.
- A call that hangs is given up at that moment too, and the job starts without a claim. A watcher that hangs for a minute ends, and its claim with it.
- One pass takes about 0.15 seconds, and a watcher about 15 MB while the job runs.

[`hooks/agent-shell.sh`](../hooks/agent-shell.sh) does this for every Claude Code, Codex and Antigravity agent on a machine. Its first lines say how to switch it on and off. An agent inside a sandbox that cannot read the file does not wait, and its commands run as before. It adds up to two milliseconds to a command that is no test, build or type check.

Why these numbers: a day of real test commands (4,311 on a laptop, 2,805 on a small server) was replayed with different rules. Waiting for idle processors, or keeping to the number there are, made the day longer by up to half. Sharing them twice over and waiting only for memory made it 17 to 35% shorter where memory was short, and never longer. Letting in one job at a time while memory is short made the day of the small server 55% longer than no gate. The order in the line, and waiting 30, 60 or 120 seconds, made no difference worth having. The replay assumes that jobs slow down evenly when they share, so take the direction from it, not the exact size.

## Profiles and client boundaries

Relative to the configured floor, disk state escalates below 140%, 115%, 100% and 50% through healthy, watch, constrained, hold and emergency. Recovery requires five additional percentage points at each boundary. The previous local heartbeat supplies state. RAM pressure and active claims can independently block admission.

Stage a restricted Mac with `siso-disk install-agent --profile mac-client-local-only --stage-only`. Staging alone does not change a live profile. The installed role or a private policy selecting it forces the integer-only v2 heartbeat even with a different CLI role. `heartbeat --strict-numeric --json` returns the raw object without a CLI envelope. Only v, ts, free_mib, total_mib, floor_mib, ram_pct, swap_mib and state are permitted. State is 0–4 in severity order. Missing RAM and swap readings are -1. Node labels come from the receiving roster. This profile denies Git archives and all external tiers. These are technical controls for local processing under Vietnam Law 91/2025/QH15 and Decree 356/2025/ND-CP.

## Preserve changes

`siso-disk preserve . --include notes.txt` snapshots tracked edits, staged additions and each named non-ignored untracked file. Use a repository root with a configured origin and a matching policy tenant or workspace. Use `--tenant` for explicit selection. A temporary index and object store leave the working tree, index and refs alone. The command requires Gitleaks. It pushes a create-only archive ref and fetches that ref into a separate empty repository. Restore into a separate checkout using the returned ref and verify the reported commit. No cleanup follows a Git snapshot.

## Directory contracts and free storage

Configure private policy locally. This illustrative contract names one exact directory. TTL uses seconds and quota uses logical bytes. Either exceeded limit makes it eligible.

```json
{
  "tenant": "siso",
  "archive_roots": ["~/archives"],
  "directory_contracts": [
    {"path": "~/archives/build", "owner": "build", "tenant": "siso", "class": "L3",
     "ttl": 2592000, "quota": 1073741824, "cold_tier": "vault", "auto": false}
  ],
  "cold_tiers": {
    "vault": {"tenant": "siso", "mount": "/Volumes/Example", "volume_uuid": "REPLACE_LOCALLY"}
  }
}
```

1. Use a dedicated external volume with an existing Restic repository under its tenant directory. Set `RESTIC_PASSWORD_FILE` privately. Restic calls [siso-vault-serve](../bin/siso-vault-serve), which rechecks the UUID and serves only that directory through `rclone serve restic --stdio --append-only`. No paid endpoint or persistent daemon is needed.
2. For an explicitly public SISO contract only, set `public` to true and `cold_tier` to `hf`. Configure `cold_tiers.hf` with tenant, bucket in namespace/name form and `free_only` set to true. Use an existing account with billing disabled. The CLI checks listed namespace usage plus the archive against 100,000,000,000 bytes before `hf sync`. The operator attests free-only account status. The CLI cannot prevent concurrent external writes.
3. An optional `secondary` of `drive` needs `cold_tiers.drive` with tenant, `free_only` true and the name of an existing rclone crypt remote backed by Google Drive. It cannot act as the primary copy. No account provisioning or payment configuration occurs.

Preview `siso-disk offload ~/archives/build --json`. Add `--apply` for a real transfer. Only an explicit `auto` of true opts that contract into autopilot. Keep staging space on the local state volume. The router refuses suspicious sparse ratios, links, mounts, sensitive files, special metadata and live or leased sources. Restores verify the SHA-256 of the tar, including empty directories and modes. Consult the local intent and offload event journal for the operation ID, remote reference and digest after an interruption.

Use `siso-disk undo OP_ID` during quarantine. After at least 24 hours, purge still needs the original contract, a fresh remote readback and an unchanged local payload. Missing tools, mounts, quota evidence or verification leave local data in place. Use `siso-disk reconcile` for an interrupted move. To restore after purge, recover `payload.tar` from the recorded snapshot or object prefix, compare its digest with the receipt and extract into an empty directory.
