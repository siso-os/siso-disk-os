# Fleet at 100x — what breaks, what to build, in what order

Read this after `STEWARD-CHARTER.md`. It is the steward's standing plan for taking `siso-disk` from
2 nodes and 1 operator to ~200 nodes across several tenants (workstations, always-on servers, client
Macs, VPSes, CI runners) at 0 LLM tokens/day. Tenant-neutral by design: real hostnames and tenant
maps live only in the operator's private `~/.config/siso-disk/` (`fleet.json`, `FLEET-INVENTORY.md`).

## The three things that break first

| At 2 nodes (today) | At ~200 nodes | Consequence |
|---|---|---|
| One operator box pulls every heartbeat over SSH (`fleet_plane._fetch_remote_heartbeat`) | That box holds a route and key into every tenant; N serial SSH calls | A tenant wall becomes one compromised laptop; the page takes minutes |
| A field that fails to read becomes `0` and renders "All clear" | Nobody looks at 200 green cards | Silent rot. Happened 2026-12-05: 252 worktrees and a 9.3 GiB DB reported as 0 (`iss_0017`) |
| A human edits `fleet.json`; a lane is rsynced into `~/.local/share` | Version skew, forgotten nodes, no rollback | Fixes never reach the nodes that need them |

## Design laws for 100x (add to `INVARIANTS.md` as each ships)

1. **Every node is sovereign.** Scan, policy, autopilot and quarantine run on the node, under its own
   tenant's policy. Nothing central ever deletes, moves or compacts on a node. Central only reads.
2. **Telemetry is pushed, per tenant.** A node pushes its ≤1 KB sanitized heartbeat to *its tenant's*
   sink. An operator sees a tenant only if that tenant grants it. SSH pull stays for same-tenant LAN nodes.
   Network walls back this up: one tailnet ACL tag per tenant, no cross-tag SSH by default.
3. **Unknown is a state, not a zero.** Every heartbeat field is a number or `null`; `null` renders
   "unknown" and blocks "All clear". A node whose heartbeat is older than 3 h is `STALE`, and STALE is the alert.
   Each rate needs at least 6 distinct readings contributing to valid slopes over 12 h or more. In v2.7.1+, `gbpd_24h` and `gbpd_7d` independently use `-1` for learning. Zero means measured flat or increasing free space. At or below the floor, `days_to_floor` is always zero, even while learning.
4. **Releases, not copies.** Nodes run a tagged, sha256-verified release. Rings: operator workstation →
   always-on server (48 h clean) → client nodes. Heartbeat carries version; the page flags skew > 1 minor.
   Rollback is the previous release dir.
5. **Prevent before you clean.** A new worktree should cost O(changed files), not O(node_modules):
   reflink deps on create (`clone-deps`), one package store per filesystem, shared build caches.
   Cleaning is the fallback, not the product.
6. **One fingerprint, one fix, every node.** Issues dedupe fleet-wide by fingerprint and rank by
   GiB × nodes affected. The fix lands once in a project kernel or the engine, then rides the release ring.
7. **Attention budget.** Steady state is 0 LLM tokens/day. Escalation: L1/L1.5 auto → WARN issue →
   CRITICAL (below floor, or < 3 days to floor, or STALE > 12 h) wakes the steward with the fleet page.
   Opus decides only L4.

## Roadmap (do in order; each is one PR with a regression test)

| # | Ship | Proves it worked |
|---|---|---|
| R0 | Heartbeat reads the scanner's real schema; unreadable → `null`; below-floor outranks everything (`iss_0017`) | Live index reads 252 wt / 9.47 GiB, not 0 / 0; old code fails `tests/test_v24_heartbeat_truth.py` |
| R1 | Page states: `STALE` (scan > 3 h old), `learning` burn, version skew, `NOT ENROLLED` nodes we are responsible for (done v2.4.0) | `tests/test_v24_fleet_states.py` |
| R2 | `clone-deps` on worktree create (T3 Code `worktreeLayout.create`) + one pnpm store per FS (`KRN-01`) | New lane's exclusive bytes < 200 MB on Btrfs/APFS (`btrfs fi du` / `du` shared vs exclusive) |
| R3 | `siso-disk enroll --tenant <t> --role <r>`: node id, tenant sink, policy; offboard archives the entry | Fresh VM enrolls in one command; operator view shows it within 1 h; other tenants cannot read it |
| R4 | Tagged releases + `install-agent --release vX --sha256 …` + rings | Skewed node shows on the page; rollback restores previous version in < 1 min |
| R5 | Fleet fingerprint rollup ranked by GiB × nodes (`OBS-01`) | Same fingerprint on 2 nodes collapses to 1 row with both counts |
| R6 | App-DB adapters: compact only when the owning app is stopped, local only (`KRN-03`) | `VACUUM INTO` on a copy, size delta recorded, app restarts clean |
| R7 | `ci-runner` role: post-job workspace hibernation (`CI-01`) | Runner work dir steady state < 6 GiB across 20 jobs |

## Scoreboard (put on the fleet page once R1 ships)

- Fresh heartbeats (< 2 h): 100% of enrolled nodes. Unknown fields: 0.
- Nodes below floor: 0. Lowest days-to-floor across the fleet: ≥ 14.
- Exclusive bytes per new worktree: ≤ 200 MB.
- Version skew: ≤ 1 minor. LLM tokens/day in steady state: 0.
