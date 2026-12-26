# Release receiver

`bin/siso-release-receive` installs signed `bedrock-machine` releases on a client machine and can go back from them. It
needs Python 3.9 or later on Linux or macOS and nothing else. The machine fetches; nothing connects in.

It trusts a signature, never a host. It never replaces live data that somebody has written to. When it cannot prove that going
back is safe, it stops, holds outbound messages and waits for a person.

## Set up a machine

```text
/srv/app/                    the install folder (--root, or SISO_RELEASE_ROOT)
  keys.json  config.json     you write these two
  current -> releases/2.4.0-seq12
  previous -> releases/2.3.0-seq11
  releases/  quarantine/  backups/  logs/
  state.json  journal.jsonl
```

`config.json` (every field can be left out, but a release for a machine without a `profile` is refused):

```json
{
  "profile": "demo-client",
  "db_path": "/srv/data/shop.sqlite",
  "library_dir": "/srv/data/library",
  "sources": [
    "https://github.com/acme-shop/app/releases/latest/download",
    "https://releases.example.com/app"
  ],
  "service_stop": ["/usr/bin/systemctl", "stop", "app"],
  "service_start": ["/usr/bin/systemctl", "start", "app"]
}
```

**Set `service_stop` and `service_start`.** Without them the app keeps the database open, and the receiver then refuses to publish
a migration or put a backup back. Both commands must be safe to run twice. The database and library live outside the install folder.

`keys.json` holds public keys only:

```json
{
  "schema": "siso.bedrock-machine-keys/1",
  "keys": {
    "rel-2026": {"status": "active", "public_key": "ed25519:<base64>"},
    "rel-2027": {"status": "next", "public_key": "ed25519:<base64>"},
    "rel-2025": {"status": "revoked", "public_key": "ed25519:<base64>"}
  }
}
```

To replace a key: add the new one as `next` on every machine, sign with it, make it `active`, then mark the old one `revoked`. Keep
revoked entries: the same key under another name stays refused. Whoever can write this file decides what runs, so keep it
writable by the installing user only.

## Commands

| Command | What it does |
|---|---|
| `apply` | Verify, back up, migrate, flip and check. `--source URL` (repeat it) or `--manifest FILE` |
| `recover` | Finish or undo what a crash or power cut interrupted. Run it at boot, before the app starts |
| `rollback` | Go back to `previous` under the same rules. `--keep-live-data --operator NAME` keeps today's data under the old code |
| `status` | What is installed and what waits for a person |
| `clear-outbound-pause --reconciled-by NAME` | Allow sending again |

`--dry-run` and `--json` work everywhere. Exit codes: 0 done, 1 refused and nothing changed, 2 wrong use, 3 went back to the release
before, 4 a person must decide.

## The manifest

At a source, the manifest is `bedrock-machine-<platform>-<arch>.json`, next to its artifact.

| Field | Rule |
|---|---|
| `schema` | `siso.bedrock-machine-release/2` |
| `version`, `profile` | Up to 64 plain characters. The profile must be this machine's |
| `key_id` | A key in `keys.json` that is not revoked |
| `sequence` | Whole number up to 2^64-1, higher than any this machine has ever tried |
| `expires_at` | RFC 3339, UTC |
| `platform`, `arch` | `linux` or `darwin`; `x86_64` or `arm64` |
| `artifact_sha256` | Of the `.tar.gz`, which holds plain files and folders only |
| `db_migration_mode` | `none`, `expand-compatible` or `breaking-no-auto-rollback` |
| `schema_version` | The database schema this code writes |
| `min_compatible_schema_version` | The oldest code, by its `schema_version`, that can work on the new schema |
| `min_free_mib` | Free space that must be left afterwards |
| `signature` | Base64 Ed25519 |
| `artifact_name`, `issued_at`, `notes` | Optional |
| `health_check`, `migrate` | `{"command": "bin/health", "args": [], "timeout_s": 60}`, a program in the artifact. A release that nothing checks is refused, so give `health_check` here or in `config.json` |

Unknown fields are refused. The signature covers the manifest without `signature`, as JSON with sorted keys, no spaces and ASCII only:

```bash
python3 -c 'import json,sys; from disk_os.release_receiver.trust import canonical_bytes
sys.stdout.buffer.write(canonical_bytes(json.load(open("manifest.json"))))' > message
openssl pkeyutl -sign -rawin -inkey release-key.pem -in message | base64
```

## What happens during an install

| `PENDING` says | Work | After a power cut here |
|---|---|---|
| `STAGE` | Unpack beside the running release | Old release, data untouched |
| `BACKUP` | Stop the service. Copy the database (SQLite's online backup) and the library to `backups/<time>-seq<N>/` | Old release, data untouched |
| `MIGRATE` | Run `migrate` on a **copy**. Publish it in one transaction if the live data still equals the backup | Old release and old data |
| `FLIP` | Swap `previous` and `current` | Old release and old data, or a halt |
| `HEALTHCHECK` | Start the service, run the check | Old release and old data, or a halt |
| `COMMITTED` | Record it | The new release |

The number is used up before `STAGE`. It stays used after a failure, a rollback or a lost `state.json`, because the journal
records it as well. The failed release moves to `quarantine/<version>-seq<N>`. Publish the fix under a higher number.

**Writing a migration.** Read `SISO_DB_PATH` and `SISO_LIBRARY_DIR`; both are copies. If the app migrates its own database at start
instead, the receiver sees writes after the flip and will halt rather than go back.

## When it stops for a person

After the flip it goes back by itself only if all of these hold:

- the release is not `breaking-no-auto-rollback`, and the old code's `schema_version` is at least `min_compatible_schema_version`;
- `--no-auto-rollback` was not given;
- the database and the library are byte for byte what they were at the flip. A health check that writes counts as a write.

A release that could never go back by itself is refused up front, unless a person adds `--allow-breaking-stop`.

Otherwise it writes `HALTED_NEEDS_HUMAN.json`, stops the service, changes no data and refuses new releases. Then choose, with your name
in `--operator`:

| `recover --resolve` | Code | Data |
|---|---|---|
| `keep-current` | Stays as it is | Stays as it is |
| `flip-back` | The release before | Stays as it is. Refused when the old code cannot read it |
| `restore-snapshot` | The release before | The backup. What it replaces is copied to `backups/` first |

## Rule for anything that sends messages

An older copy of a database brings back its old outbox, so messages could go out twice. **Before each send, look for
`OUTBOUND_PAUSED.json` in the install folder. If it is there, do not send.** It appears before any backup is put back and at every halt,
and stays through later releases. Compare the outbox with what was really sent, then run `clear-outbound-pause`.

## Limits

- One SQLite file and one library folder. PostgreSQL needs its own backup and restore step.
- The database is locked while it is compared and replaced. A folder cannot be, so only `service_stop` protects the library then.
- A database in rollback-journal mode does not show an idle app that has it open. WAL mode does.
- Old releases and backups are never deleted. `min_free_mib` refuses an install before the disk is full.
- A machine whose clock is wrong can accept an expired manifest. The sequence still refuses an older one.
- `r2.dev` addresses and plain http are refused, also after a redirect. `--dev-sources` allows `r2.dev`, and http to this machine only.
