#!/usr/bin/env python3
"""Fail when built release binaries exceed their KiB size budget."""

from __future__ import annotations

import sys
from pathlib import Path

BUDGET_KIB: dict[str, int] = {
    "build/obj/release/loader/arm64-v8a/stripped/libzygisk.so": 430,
    "build/obj/release/loader/arm64-v8a/stripped/libzygisk_ptrace.so": 100,
    "build/obj/release/zygiskd/arm64-v8a/zygiskd": 56,
    "build-apatch/obj/release/loader/arm64-v8a/stripped/libzygisk.so": 430,
    "build-apatch/obj/release/loader/arm64-v8a/stripped/libzygisk_ptrace.so": 100,
    "build-apatch/obj/release/zygiskd/arm64-v8a/zygiskd": 60,
}


def under_roots(path: str, roots: list[str]) -> bool:
    if not roots:
        return True
    return any(path == r or path.startswith(r + "/") for r in roots)


def main() -> int:
    roots = [a.rstrip("/") for a in sys.argv[1:]]
    failed = False

    for path_str, limit in sorted(BUDGET_KIB.items()):
        if not under_roots(path_str, roots):
            continue
        p = Path(path_str)
        if not p.is_file():
            print(f"MISSING                {path_str}")
            failed = True
            continue
        actual = (p.stat().st_size + 1023) // 1024
        over = actual > limit
        failed |= over
        status = "OVER" if over else "ok  "
        print(f"{actual:6} KiB / {limit:6} KiB  {status}  {path_str}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
