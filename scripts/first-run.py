#!/usr/bin/env python3
"""Follow the README of an unpacked release archive, word for word.

Takes the code blocks of "Install a release" after the download, runs them in
one shell inside the archive and compares each status that curl prints with
the comment behind its line.

Usage: first-run.py <directory of the unpacked archive>
"""

import re
import subprocess
import sys
from pathlib import Path

WAIT = """
for port in 9000 8080; do
  for _ in $(seq 100); do (: < /dev/tcp/127.0.0.1/$port) 2> /dev/null && break; sleep 0.1; done
done
"""


def blocks(readme: str) -> list[str]:
    section = readme.split("### Install a release\n", 1)[1]
    section = re.split(r"^#{2,3} ", section, maxsplit=1, flags=re.MULTILINE)[0]
    return re.findall(r"```sh\n(.*?)```", section, re.DOTALL)


def main() -> int:
    home = Path(sys.argv[1])
    _, start, *rest = blocks((home / "README.md").read_text())
    if not rest:
        sys.exit("the README has no steps after the start")
    expected = re.findall(r"^curl .*# (\d{3})$", "".join(rest), re.MULTILINE)
    # A person needs a moment between the blocks, a script has to wait.
    script = "set -eo pipefail\ntrap 'kill $(jobs -p)' EXIT\n" + start + WAIT + "".join(rest)
    done = subprocess.run(["bash", "-c", script], cwd=home, stdout=subprocess.PIPE, text=True, timeout=300)
    print(done.stdout)
    seen = re.findall(r"^\d{3}$", done.stdout, re.MULTILINE)
    print(f"expected {expected}, got {seen}, exit {done.returncode}")
    return 0 if done.returncode == 0 and len(expected) >= 4 and seen == expected else 1


if __name__ == "__main__":
    sys.exit(main())
