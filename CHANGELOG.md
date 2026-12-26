# Disk OS changelog

Read upgrades in ascending version order with [UPDATING.md](UPDATING.md).

## v5.1.0

### Upgrades

#### Preserve local policy choices

- Why: Merging a profile could repopulate deliberately empty lists or write a second policy outside the configured directory.
- Do: Install the changed fleet module. Check the active policy before requesting a merge.
- Only when: A machine uses profile installation or policy merging.
- Restarts: None. Leave disabled units off.
- Check: `siso-disk install-agent --dry-run --profile linux-workstation --json` on Linux, or use the matching Mac profile. Verify `policy_path` and compare the empty lists with your backup after any approved merge.

#### Plan updates and keep receipts

- Why: Replacing an installed tree wholesale loses local edits and can undo deliberate removals.
- Do: Compare both release trees with the installed files, back up approved changes and record each transition.
- Only when: Updating an existing install. For an older CLI, use the verified target's `bin/siso-disk`.
- Restarts: None.
- Check: `siso-disk update --status --json` shows the expected commit and no unfinished update after completion.

### Fresh installs only

#### Open setup in T3 Code

- Why: A first audit can identify the largest consumers before enabling any scheduled work.
- Do: Open the README link or copy its prompt, then follow [the setup playbook](setup/PLAYBOOK.md).
- Only when: Disk OS is absent.
- Restarts: None.
- Check: Compare `siso-disk doctor --json` with the first audit and review `siso-disk autopilot` without applying it.
