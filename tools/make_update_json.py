#!/usr/bin/env python3
"""Generate the manager update channel JSON for one release flavour."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import subprocess
import sys
from pathlib import Path


def git(repo: Path, *args: str) -> str | None:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else None


def version_code_of(name: str) -> int | None:
    if not name.endswith("-release.zip"):
        return None
    parts = name[: -len("-release.zip")].rsplit("-", 3)
    if len(parts) < 4:
        return None
    _, version, code, _ = parts
    if not version.startswith("v") or not code.isdigit():
        return None
    return int(code)


def version_of(name: str) -> str | None:
    if not name.endswith("-release.zip"):
        return None
    parts = name[: -len("-release.zip")].rsplit("-", 3)
    return parts[1] if len(parts) >= 4 else None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--pattern", required=True)
    args = parser.parse_args()

    out_dir = Path(args.tree) / "out"
    archives = sorted(
        p for p in out_dir.iterdir() if p.is_file() and fnmatch.fnmatch(p.name, args.pattern)
    ) if out_dir.is_dir() else []

    if not archives:
        print(f"no release archive found for {args.pattern}", file=sys.stderr)
        return 1

    best: tuple[int, str, Path] | None = None
    for p in archives:
        code = version_code_of(p.name)
        if code is None:
            continue
        cand = (code, p.name, p)
        if best is None or cand[:2] > best[:2]:
            best = cand

    if best is None:
        print(f"cannot parse versionCode from {', '.join(p.name for p in archives)}", file=sys.stderr)
        return 1

    version_code, name, _ = best
    version = version_of(name)
    if not version:
        print(f"cannot parse version from {name}", file=sys.stderr)
        return 1

    repo = Path.cwd()
    prev = git(repo, "describe", "--tags", "--abbrev=0")
    log_range = f"{prev}..HEAD" if prev else "-50"
    commits = git(repo, "log", "--pretty=- %s", log_range) or ""
    head = git(repo, "rev-parse", "HEAD") or ""
    tag = git(repo, "rev-parse", "-q", "--verify", f"refs/tags/{version}")

    out_path = Path(args.output)
    if tag is None:
        print(f"WARNING: tag {version} does not exist yet; {out_path.name}'s zipUrl will 404 until it is cut")
    elif tag != head:
        print(f"WARNING: tag {version} does not point at HEAD ({tag})")

    repository = os.environ.get("GITHUB_REPOSITORY")
    if not repository:
        print("GITHUB_REPOSITORY is not set; the zipUrl cannot be built", file=sys.stderr)
        return 1

    payload = {
        "version": version,
        "versionCode": version_code,
        "zipUrl": f"https://github.com/{repository}/releases/download/{version}/{name}",
        "changelog": f"VexZygisk {version}\n\n{commits}",
    }
    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")

    print(out_path)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
