#!/usr/bin/env python3
"""Check Markdown files for banned characters, broken relative links and
leftovers of a merge conflict."""

import re
import subprocess
import sys
from pathlib import Path

BANNED = {"—": "em dash", "–": "en dash"}
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def tracked_markdown() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "*.md"], check=True, capture_output=True, text=True
    )
    return [Path(line) for line in out.stdout.splitlines() if line]


def check(path: Path) -> list[str]:
    errors = []
    in_code = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        for char, name in BANNED.items():
            if char in line:
                errors.append(f"{path}:{number}: {name} is not allowed")
        if line.startswith(("<<<<<<< ", ">>>>>>> ")) or line == "=======":
            errors.append(f"{path}:{number}: a merge conflict was left in")
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        for target in LINK.findall(line):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            file_part = target.split("#", 1)[0]
            if file_part and not (path.parent / file_part).exists():
                errors.append(f"{path}:{number}: broken link to {target}")
    return errors


def main() -> int:
    errors = [error for path in tracked_markdown() for error in check(path)]
    for error in errors:
        print(error)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
