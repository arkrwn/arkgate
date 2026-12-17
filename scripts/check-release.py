#!/usr/bin/env python3
"""Check that crates, chart, changelog and tag name the same version, and that
ATTRIBUTION.md names every module that the crates use.

Without an argument the changelog is not checked. With a tag,
such as v0.1.0, the changelog must also have a dated section for it. Prints
the version.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMVER = re.compile(r"\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?")
GITHUB = "https://github.com/arkrwn/arkgate"
LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")


def problems(tag: str | None) -> tuple[str, list[str]]:
    # The machine that builds the binaries has a Python without this module.
    import tomllib

    found = []
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if not SEMVER.fullmatch(version):
        found.append(f"{version} is not a version that can be released")
    chart = (ROOT / "deploy/helm/arkgate/Chart.yaml").read_text()
    for key in ("version", "appVersion"):
        match = re.search(rf'^{key}: "?([^"\n]+)"?$', chart, re.MULTILINE)
        if not match or match[1] != version:
            found.append(f"{key} of the chart is {match and match[1]}, the crates have {version}")
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    for package in lock:
        if package["name"].startswith("arkgate-") and package["version"] != version:
            found.append(f"Cargo.lock has {package['name']} {package['version']}")
    thanks = (ROOT / "ATTRIBUTION.md").read_text()
    for manifest in sorted(ROOT.glob("crates/*/Cargo.toml")):
        crate = tomllib.loads(manifest.read_text())
        for name in {**crate.get("dependencies", {}), **crate.get("dev-dependencies", {})}:
            if not name.startswith("arkgate-") and not re.search(rf"\b{re.escape(name)}\b", thanks):
                found.append(f"ATTRIBUTION.md does not name {name}, used by {manifest.parent.name}")
    if tag is not None:
        if tag != f"v{version}":
            found.append(f"the tag is {tag}, the crates have {version}")
        heading = rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}$"
        if not re.search(heading, (ROOT / "CHANGELOG.md").read_text(), re.MULTILINE):
            found.append(f"CHANGELOG.md has no dated section for {version}")
    return version, found


def expand(text: str, tag: str) -> str:
    """Rewrites the relative links of a section for the release page.

    On a release page a link such as docs/admin.md points into the releases
    directory and is broken. It becomes a link to the file at that tag.
    """

    def one(match: re.Match) -> str:
        label, target = match[1], match[2]
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
            return match[0]
        path, _, anchor = target.partition("#")
        kind = "tree" if (ROOT / path).is_dir() else "blob"
        link = f"{GITHUB}/{kind}/{tag}/{path}"
        if anchor:
            link += f"#{anchor}"
        return f"[{label}]({link})"

    return LINK.sub(one, text)


def notes(tag: str) -> str:
    """The changelog section of a version, with links to that tag."""
    version = tag.removeprefix("v")
    text = (ROOT / "CHANGELOG.md").read_text()
    match = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", text, re.MULTILINE | re.DOTALL)
    return expand(match[1].strip(), tag) if match else ""


def main() -> int:
    if sys.argv[1:2] == ["--notes"]:
        print(notes(sys.argv[2]))
        return 0
    if sys.argv[1:2] == ["--links"]:
        print(expand((ROOT / sys.argv[2]).read_text(), sys.argv[3]), end="")
        return 0
    version, found = problems(sys.argv[1] if len(sys.argv) > 1 else None)
    for problem in found:
        print(problem, file=sys.stderr)
    print(version)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
