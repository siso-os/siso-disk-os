"""siso-release-receive: take a signed bedrock-machine release, or go back from one."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, List, Optional

from .engine import EXIT_NEEDS_HUMAN, EXIT_REFUSED, Receiver
from .errors import NeedsHuman, Refused

_FLAG_COMMANDS = {"--recover": "recover", "--rollback": "rollback", "--status": "status", "--clear-outbound-pause": "clear-outbound-pause"}
_CHOICES = ("keep-current", "flip-back", "restore-snapshot")


def _parser() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    shared.add_argument("--root", type=Path, help="install folder (or SISO_RELEASE_ROOT)")
    shared.add_argument("--keys", type=Path, help="public keys (default: <root>/keys.json)")
    shared.add_argument("--profile", help="what this machine is; a release for another profile is refused")
    shared.add_argument("--db-path", type=Path, help="the app's SQLite file")
    shared.add_argument("--library-dir", type=Path, help="the folder of files that belongs with the database")
    shared.add_argument("--dry-run", action="store_true", help="check everything, change nothing")
    shared.add_argument("--json", action="store_true", help="print the receipt as one JSON object")

    parser = argparse.ArgumentParser(prog="siso-release-receive", description=__doc__, parents=[shared], epilog=(
        "Exit codes: 0 done, 1 refused and nothing changed, 2 wrong use, 3 went back to the release before, 4 a person must decide."))
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    apply = commands.add_parser("apply", parents=[shared], help="verify, back up, migrate, flip and check a release")
    apply.add_argument("--manifest", type=Path, help="signed manifest file, instead of the one at a source")
    apply.add_argument("--artifact", type=Path, help="artifact file (default: next to --manifest)")
    apply.add_argument("--source", action="append", default=[], help="https folder with the release; repeat it, first one first")
    apply.add_argument("--manifest-name", help="manifest file name at a source (default: bedrock-machine-<platform>-<arch>.json)")
    apply.add_argument("--auto-rollback", dest="auto_rollback", action="store_true", default=True, help="go back by itself on failure (default)")
    apply.add_argument("--no-auto-rollback", dest="auto_rollback", action="store_false", help="stop for a person on failure")
    apply.add_argument("--allow-breaking-stop", action="store_true",
                       help="accept that this release cannot be undone by itself: a failed check stops the machine")
    apply.add_argument("--dev-sources", action="store_true", help="development only: allow r2.dev and http on this machine")

    recover = commands.add_parser("recover", parents=[shared], help="finish or undo what a crash or power cut interrupted")
    recover.add_argument("--resolve", choices=_CHOICES, help="end a halt the way a person decided")
    recover.add_argument("--operator", help="who decided")

    rollback = commands.add_parser("rollback", parents=[shared], help="go back to the previous release")
    rollback.add_argument("--keep-live-data", action="store_true", help="old code, today's data: for when people have worked since")
    rollback.add_argument("--operator", help="who decided (needed with --keep-live-data)")

    commands.add_parser("status", parents=[shared], help="what is installed and whether anything waits for a person")
    clear = commands.add_parser("clear-outbound-pause", parents=[shared], help="let the app send again after a restore")
    clear.add_argument("--reconciled-by", help="who compared the restored queue with what was really sent")
    return parser


def _run(args: argparse.Namespace) -> Any:
    root = getattr(args, "root", None) or os.environ.get("SISO_RELEASE_ROOT")
    if not root:
        raise Refused("root_needed", why="give --root or set SISO_RELEASE_ROOT")
    dry_run = getattr(args, "dry_run", False)
    receiver = Receiver(Path(root), sources=getattr(args, "source", None), production=not getattr(args, "dev_sources", False),
                        **{name: getattr(args, name, None) for name in ("keys", "profile", "db_path", "library_dir")})
    if args.command == "apply":
        return receiver.apply(manifest=args.manifest, artifact=args.artifact, manifest_name=args.manifest_name, dry_run=dry_run,
                              auto_rollback=args.auto_rollback, allow_breaking_stop=args.allow_breaking_stop)
    if args.command == "recover":
        return receiver.recover(resolve=args.resolve, operator=args.operator, dry_run=dry_run)
    if args.command == "rollback":
        return receiver.rollback(keep_live_data=args.keep_live_data, operator=args.operator, dry_run=dry_run)
    if args.command == "clear-outbound-pause":
        return receiver.clear_outbound_pause(args.reconciled_by, dry_run=dry_run)
    return receiver.status()


def main(argv: Optional[List[str]] = None) -> int:
    words = list(sys.argv[1:] if argv is None else argv)
    for index, word in enumerate(words):  # `--recover` and `recover` are the same request
        if word in _FLAG_COMMANDS:
            words.insert(0, _FLAG_COMMANDS[words.pop(index)])
            break
    args = _parser().parse_args(words)
    try:
        code, receipt = _run(args)
    except Refused as refusal:
        code = EXIT_NEEDS_HUMAN if isinstance(refusal, NeedsHuman) else EXIT_REFUSED
        receipt = {"ok": False, "action": "refused", "changed": False, "error": refusal.code, **refusal.detail}
    except OSError as error:
        code, receipt = EXIT_REFUSED, {"ok": False, "action": "stopped", "error": type(error).__name__, "why": error.strerror,
                                       "next": "run recover"}
    if getattr(args, "json", False):
        print(json.dumps(receipt, sort_keys=True))
    else:
        shown = [f"{key}={value if isinstance(value, (str, int)) else json.dumps(value, sort_keys=True)}"
                 for key, value in receipt.items() if key not in ("ok", "action") and value is not None]
        print(" ".join([f"{receipt['action']}:", *shown]), file=sys.stdout if receipt["ok"] else sys.stderr)
    return code
