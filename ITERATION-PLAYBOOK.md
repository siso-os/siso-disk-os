# SISO Disk OS — Multi-Model Adversarial Iteration Playbook

Use this loop whenever advancing `siso-disk` to a new phase or modifying deletion, quarantine, lease, or backup logic:

1. **Measure Ground Truth First (Read-Only):** Never design from assumptions. Inspect live kernel allocation tables, real process file descriptors, SQLite pragmas, and existing host hooks before changing the architecture.
2. **Design From First Principles ("Delete the Part"):** Remove unnecessary daemons, duplicate caches, and speculative abstractions before optimizing or automating.
3. **Adversarial Multi-Angle Review:** Review every non-trivial spec or mutation PR from three orthogonal angles before merging:
   - *Filesystem & data-loss reality* (CoW extents, ignored files, tracked build fixtures, live FDs, rollback links).
   - *Security, concurrency & tenant boundaries* (multi-owner races, TOCTOU syscalls, crash mid-operation, cross-tenant leakage).
   - *Simplicity & scope discipline* (delete every moving part that does not earn its existence).
4. **Convert Every Catch Into Code:** Every issue found during review or production MUST become:
   - One concise rule in [`INVARIANTS.md`](./INVARIANTS.md), and
   - One automated regression test in `tests/` (using real filesystems/git repos/restic repos where applicable).
5. **Prove Before Enabling Automation:** Run `agents/harness/disk-os/bin/check-all` (unit + real-FS tests + secret/privacy scans). Keep unattended deletion hard-disabled until 100% of adversarial refusal and byte-identical restore drills pass.
6. **Keep Cold-Boot Context Tiny:** Update [`STATE.md`](./STATE.md) (keep under 50 lines) so the next engineer or agent resumes in `<1,500` tokens.
