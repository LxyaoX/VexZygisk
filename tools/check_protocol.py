#!/usr/bin/env python3
"""Verify loader/daemon protocol enums and PROCESS_* flag bits stay synchronized."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def enum_members(text: str, name: str) -> list[str]:
    stripped = strip_comments(text)
    m = re.search(rf"\benum\s+{re.escape(name)}\s*\{{([^}}]*)\}}", stripped)
    if not m:
        raise RuntimeError(f"cannot find enum {name}")
    members: list[str] = []
    for item in m.group(1).split(","):
        item = item.strip()
        if not item:
            continue
        members.append(item.split("=", 1)[0].strip())
    return members


def flag_values(text: str) -> dict[str, int]:
    flags: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^\s*#define\s+(PROCESS_[A-Za-z0-9_]+)\s+\(\s*1u\s*<<\s*(\d+)\s*\)", line)
        if m:
            flags[m.group(1)] = int(m.group(2))
    return flags


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
    if not (root / "zygiskd").is_dir():
        root = root.parent

    daemon_hdr = (root / "zygiskd/src/constants.h").read_text(encoding="utf-8")
    loader_hdr = (root / "loader/src/include/daemon.h").read_text(encoding="utf-8")
    module_hdr = (root / "loader/src/injector/module.h").read_text(encoding="utf-8")

    daemon_actions = enum_members(daemon_hdr, "DaemonSocketAction")
    loader_actions = enum_members(loader_hdr, "rezygiskd_actions")

    failed = False
    if daemon_actions != loader_actions:
        failed = True
        print("ACTION MISMATCH between the daemon and the loader:")
        for i in range(max(len(daemon_actions), len(loader_actions))):
            d = daemon_actions[i] if i < len(daemon_actions) else "(missing)"
            l = loader_actions[i] if i < len(loader_actions) else "(missing)"
            mark = "  " if d == l else "! "
            print(f"{mark}{i:2}  daemon={d:24} loader={l}")

    daemon_flags = flag_values(daemon_hdr)
    loader_flags = flag_values(module_hdr)
    if daemon_flags != loader_flags:
        failed = True
        print("FLAG MISMATCH between the daemon and the loader:")
        for name in sorted(set(daemon_flags) | set(loader_flags)):
            d = str(daemon_flags.get(name, "(missing)"))
            l = str(loader_flags.get(name, "(missing)"))
            if d != l:
                print(f"! {name:26} daemon={d:14} loader={l}")

    if not failed:
        print(f"protocol check ok: {len(daemon_actions)} actions, {len(daemon_flags)} flags")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
