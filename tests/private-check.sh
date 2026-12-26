#!/usr/bin/env bash
# Optional argument: checkout to inspect. PRIVATE_TERMS adds private words, one per line,
# without publishing them in the rules or in the build log.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# Preserve the legacy custom-terms invocation from the target checkout root.
if [[ $# == 0 && -n ${PRIVATE_TERMS:-} && -e .git ]]; then
    REPO_ROOT=$PWD
fi
cd -- "${1:-$REPO_ROOT}"
python3 - <<'PY'
import os
import re
import subprocess
import sys

rules = {
    "home": rb"/(?:Users|home)/(?!(?:example|user|runner|test|tester|me|you)(?![\w.-]))[\w.-]+",
    "private address": rb"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}(?!\d)",
    "private key": rb"-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----",
    "token": rb"(?<![a-z0-9])(?:gh[pousr]_|github_pat_|sk-|AIza)[a-z0-9_-]{12,}",
    "internal host": rb"\b(?!(?:env|settings|host)\.local\b)[\w-]+(?:\.[\w-]+)*\.(?:ts\.net|internal|local)\b",
}
words = [re.escape(os.fsencode(s.strip())) for s in os.environ.get("PRIVATE_TERMS", "").splitlines() if s.strip()]
if words:
    rules["private identifier"] = rb"(?<!\w)(?:" + b"|".join(words) + rb")(?!\w)"
checks = [(kind, re.compile(pattern, re.I)) for kind, pattern in rules.items()]
tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "."]).split(b"\0")
failed = False
for number, path in enumerate(filter(None, tracked), 1):
    # Check link text itself. Never follow a tracked link outside the checkout.
    try:
        if os.path.islink(path):
            content = os.readlink(path)
        else:
            with open(path, "rb") as f:
                content = f.read()
    except OSError:
        print(f"private-check: cannot inspect tracked file #{number}", file=sys.stderr)
        failed = True
        continue
    for kind, pattern in checks:
        hit = pattern.search(content)
        if hit or pattern.search(path):
            # A filename may itself contain a secret. Print only the index and line.
            line = content.count(b"\n", 0, hit.start()) + 1 if hit else 0
            print(f"private-check: {kind} in tracked file #{number}, line {line}", file=sys.stderr)
            failed = True
if failed:
    sys.exit(1)
print("private-check: tracked files clean")
PY
