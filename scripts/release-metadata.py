#!/usr/bin/env python3
"""Write down what a release was built from.

    release-metadata.py build <target> <archive> <binary>
        prints the record of one build: compiler, machine and checksums

    release-metadata.py release <directory>
        joins the records in the directory into release-metadata.json, checks
        each CycloneDX file there and removes the records

The values that only the workflow knows come from the environment. Nothing
here is taken from a request, and every command gets a list of arguments.
"""

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def output(*command: str) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True, cwd=ROOT).stdout.strip()


def build(target: str, archive: Path, binary: Path) -> dict:
    rustc = dict(
        line.split(": ", 1) for line in output("rustc", "-vV").splitlines() if ": " in line
    )
    if rustc["host"] != target:
        raise SystemExit(f"the compiler builds for {rustc['host']}, the release names {target}")
    return {
        "target": target,
        "rustc": output("rustc", "-V"),
        "rustc_commit": rustc["commit-hash"],
        "llvm": rustc["LLVM version"],
        "cargo": output("cargo", "-V"),
        "profile": "release",
        "locked": True,
        "runner": {
            "image": os.environ.get("ImageOS", ""),
            "image_version": os.environ.get("ImageVersion", ""),
            "arch": os.environ.get("RUNNER_ARCH", ""),
            "libc": " ".join(platform.libc_ver()),
        },
        "archive": {"name": archive.name, "sha256": sha256(archive)},
        "binary_sha256": sha256(binary),
    }


def optional_digest(name: str) -> str | None:
    value = os.environ.get(name, "")
    if value and not DIGEST.fullmatch(value):
        raise SystemExit(f"{name} is not a sha256 digest")
    return value or None


def release(directory: Path) -> tuple[dict, list[Path]]:
    records = sorted(directory.glob("*.build.json"))
    builds = [json.loads(path.read_text()) for path in records]
    if not builds:
        raise SystemExit(f"{directory} has no record of a build")
    for one in builds:
        archive = directory / one["archive"]["name"]
        if sha256(archive) != one["archive"]["sha256"]:
            raise SystemExit(f"{archive.name} is not the file that was built")

    sboms = []
    for path in sorted(directory.glob("*.cdx.json")):
        sbom = json.loads(path.read_text())
        if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
            raise SystemExit(f"{path.name} is not a CycloneDX list with components")
        sboms.append(
            {"name": path.name, "spec_version": sbom.get("specVersion"), "components": len(sbom["components"])}
        )
    for one in builds:
        if one["archive"]["name"].replace(".tar.gz", ".cdx.json") not in [sbom["name"] for sbom in sboms]:
            raise SystemExit(f"{one['archive']['name']} has no CycloneDX list")

    image = None
    if os.environ.get("IMAGE"):
        image = {
            "name": os.environ["IMAGE"],
            # Empty in a rehearsal, which uploads no image.
            "digest": optional_digest("IMAGE_DIGEST"),
            "base": os.environ.get("BASE_IMAGE") or None,
            "base_digest": optional_digest("BASE_DIGEST"),
        }

    epoch = int(output("git", "log", "-1", "--format=%ct"))
    if os.environ.get("SOURCE_DATE_EPOCH", str(epoch)) != str(epoch):
        raise SystemExit("SOURCE_DATE_EPOCH is not the time of the commit")
    return {
        "name": "arkgate",
        "version": os.environ.get("VERSION") or None,
        "source": {
            "repository": f"https://github.com/{os.environ['GITHUB_REPOSITORY']}"
            if os.environ.get("GITHUB_REPOSITORY")
            else None,
            "commit": output("git", "rev-parse", "HEAD"),
            "ref": os.environ.get("GITHUB_REF") or None,
            "source_date_epoch": epoch,
            "cargo_lock_sha256": sha256(ROOT / "Cargo.lock"),
        },
        "workflow": {
            "ref": os.environ.get("GITHUB_WORKFLOW_REF") or None,
            "run_id": os.environ.get("GITHUB_RUN_ID") or None,
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT") or None,
        },
        "builds": sorted(builds, key=lambda one: one["target"]),
        "image": image,
        "sboms": sboms,
        # Nothing builds a release twice and compares the results.
        "reproducible": {"binary": "not verified", "archive": "not verified", "image": "not verified"},
    }, records


def main() -> int:
    if sys.argv[1:2] == ["build"] and len(sys.argv) == 5:
        print(json.dumps(build(sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4])), indent=2, sort_keys=True))
        return 0
    if sys.argv[1:2] == ["release"] and len(sys.argv) == 3:
        directory = Path(sys.argv[2])
        metadata, records = release(directory)
        (directory / "release-metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        for path in records:
            path.unlink()
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
