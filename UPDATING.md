# Upgrade Disk OS without losing local choices

Use the verified target's CLI throughout. `update` is offline. Status and planning
only read files. Recording an event appends a receipt and never installs files.

## Establish the baseline

1. Run `siso-disk update --status --json`. Check the last completed receipt and any
   unfinished start. If a run is active, leave it alone. After an interruption,
   inspect the backup and resume that same transition. Do not record a second start.
2. Obtain OLD (the exact previous release), NEW (the verified target) and INSTALLED
   (the live directory). Check the release archive with `shasum -a 256 -c SHA256SUMS`
   and compare its `DEPLOYED.json` commit to the trusted release tag using
   `git rev-parse "v$(cat "$NEW/VERSION")^{commit}"` in the verified source repository.
   Stop on a mismatch. Use the distribution's `VERSION` for upgrades. Older engine
   manifests and `--version` may report a different version.
3. Read the upgrade entries in [CHANGELOG.md](CHANGELOG.md) after OLD through NEW,
   oldest first. Check the release diff including executable bits. Compare like
   trees, limited to components actually installed on this host.

```sh
disk_update() {
  "$NEW/bin/siso-disk" update --old-dir "$OLD" --new-dir "$NEW" --installed-dir "$INSTALLED" "$@"
}
disk_update --plan --json
```

When OLD is unknown, omit `--old-dir`. A missing file could be an intentional removal.
Use `git hash-object --no-filters -- "$file"` and `git log --all --find-object=<hash>`
in the release repository. Verify that the same path and blob belonged to that
release. Recover OLD if possible. Keep unverifiable files and omissions, read all
available notes and resolve uncertainty with the owner.

## Apply the approved plan

| Plan result | Action |
| --- | --- |
| `already-current` | Leave the file alone. This also covers a resumed step. |
| `unmodified-upgrade` | Installed bytes match OLD. Replace with NEW after backup. |
| `user-modified-keep` | Preserve local values. Merge compatible upstream changes by hand. |
| `user-removed-keep` | OLD existed and the user removed it. Keep it absent. |
| `new-file` | Absent from OLD and locally. Add only if the component is in use. |
| `conflict` | Hold. Review collisions, links, unknown baselines and upstream deletions individually. |

Keep disabled timers and hooks off. Preserve policy, empty lists, permissions, ownership
and state. Never bulk-reinstall, follow links, or remove a file automatically. For a
retired file verify it still matches OLD and obtain explicit removal approval.

Explain changes, skipped items and restarts in one plan. If declined, use
`disk_update --record-event declined`. Before applying, save the installed
`doctor --json` result privately. Record the start with a short, factual summary.
Use these commands with the actual results substituted.

```sh
echo '{"doctor_before":{"status":"healthy"}}' | disk_update --record-event started --receipt -
```

Back up each affected file and its metadata in a new private directory outside the
install. List additions there too. Verify the backup and never overwrite it on resume.
Recheck each file before replacing it atomically. Follow the applicable release checks.
Run the installed `siso-disk doctor --json` again and compare health, active policy and
scheduler state. If worse, restore affected files, verify recovery and record
`disk_update --record-event stopped` with reasons in `skipped`. Otherwise record completion.

```sh
echo '{"applied":["CLI"],"skipped":[],"kept":["local policy"],"doctor_after":{"status":"healthy"}}' |
  disk_update --record-event completed --receipt -
disk_update --status --json
```

The journal is `${XDG_STATE_HOME:-$HOME/.local/state}/siso-disk/history.jsonl`.
Use the same directory and version arguments throughout. For trees lacking VERSION,
supply `--from-version` and `--to-version` explicitly. Use `--history PATH` for a
separate journal. Record only safe summaries. Never include credentials or customer data.

## Build a release

From a clean commit with a matching changelog and VERSION, run `bin/publish --dry-run`
with Git, Python 3.11+ and gitleaks installed. `bin/publish --out-dir .out/releases`
writes the commit-stamped archive and SHA256SUMS locally. Only an authorized publisher
uses `--push` to push the version tag and create a GitHub release.
