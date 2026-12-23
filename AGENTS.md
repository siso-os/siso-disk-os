# SISO Disk OS (`agents/harness/disk-os`) — Agent Operating Contract

Read these short files BEFORE editing any code here (<1,500 tokens total):
1. [`STATE.md`](./STATE.md) — current phase, live benchmarks, and next items.
2. [`INVARIANTS.md`](./INVARIANTS.md) — non-negotiable safety laws (`INV-01`–`INV-11`) distilled from multi-model red-team reviews.
3. [`ops/SOLVED-ISSUES.md`](./ops/SOLVED-ISSUES.md) & [`ops/PROJECT-KERNELS.md`](./ops/PROJECT-KERNELS.md) — compounding incident ledger and per-project storage optimization rules.

## Verification (Always Run Before Push)
```bash
agents/harness/disk-os/bin/check-all
```
Never merge or push with a failing check, a missing invariant test, or a private host/tenant string inside `agents/harness/disk-os/`.

## Core Boundaries
- **Public core vs. private policy:** This package exports MIT to `siso-os/siso-disk-os`. Keep host paths, volume UUIDs, and tenant maps strictly in external policy JSON (`$SISO_DISK_POLICY` or `~/.config/siso-disk/policy.json`).
- **Fail-closed safety:** `L0` Sacred overrides every rule; unclassified paths default to `L4` Hold. Never add blanket `git clean -fdX`, Trash sweeps, or browser-profile cleanup.
- **Zero-dependency core:** Pure Python 3.11+ stdlib + `sqlite3` (plus optional small host-compiled C syscall helper for `openat2`/`renameat2`/`statx` on Linux).
- **Product page:** `site/` holds the words (`page.json`) and moving pictures (`scenes.js`); `packages/labs-frame/page.mjs` prints it and `wrangler deploy` there publishes it. Every answer in `scenes.js` names the test that holds it; change both together.
- **Iterating safely:** Follow [`ITERATION-PLAYBOOK.md`](./ITERATION-PLAYBOOK.md) — every new failure mode discovered in review or production MUST become a permanent regression test in `tests/`.
