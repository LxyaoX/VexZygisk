#!/usr/bin/env python3
"""Module signer (machikado runtime signature, misaki whole-module signature, SHA-256 sidecars).

Pure Python 3 with built-in deterministic RFC 8032 Ed25519 signing (zero external dependencies).

Usage:
  sign.py <module_dir> <private_key> <public_key>
  sign.py --no-sign <module_dir>
  sign.py --self-test
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import tempfile
from pathlib import Path

# --- Pure-Python RFC 8032 Ed25519 ---
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_ID = (0, 1, 1, 0)


def _ed_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_mul(p: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    q = _ID
    while e > 0:
        if e & 1:
            q = _ed_add(q, p)
        p = _ed_add(p, p)
        e >>= 1
    return q


def _ed_encode(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed25519_keypair(seed: bytes) -> tuple[int, bytes, bytes]:
    if len(seed) != 32 or seed == b"\x00" * 32:
        raise ValueError("Ed25519 seed must be 32 non-zero bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pk = _ed_encode(_ed_mul(_B, a))
    return a, h[32:], pk


def ed25519_sign(seed: bytes, data: bytes) -> bytes:
    a, prefix, pk = _ed25519_keypair(seed)
    r = int.from_bytes(hashlib.sha512(prefix + data).digest(), "little") % _L
    r_enc = _ed_encode(_ed_mul(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + data).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _sort_key_path(p: Path) -> bytes:
    return os.fsencode(p)


def _walk_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for entry in sorted(root.iterdir(), key=_sort_key_path):
        if entry.is_dir():
            out.extend(_walk_files(entry))
        elif entry.is_file():
            out.append(entry)
    return out


def file_sign_data(name: str, path: Path) -> bytes:
    content = path.read_bytes()
    return name.encode("utf-8") + b"\x00" + struct.pack("<Q", len(content)) + content


def write_signature(path: Path, data: bytes, seed: bytes, public_key: bytes) -> None:
    sig = ed25519_sign(seed, data)
    path.write_bytes(sig + public_key)


def compute_sha256_hashes(root: Path) -> None:
    for path in _walk_files(root):
        if path.suffix == ".sha256":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        Path(str(path) + ".sha256").write_text(digest, encoding="utf-8")


def sign_machikado(root: Path, seed: bytes, public_key: bytes) -> None:
    entries: list[tuple[Path, str]] = []
    for name in (
        "module.prop",
        "rezygisk.sh",
        "late-load.sh",
        "sepolicy.rule",
        "post-fs-data.sh",
        "service.sh",
        "uninstall.sh",
    ):
        p = root / name
        if p.is_file():
            entries.append((p, name))

    entries.append((root / "lib64" / "libzygisk.so", "libzygisk.so"))
    entries.append((root / "bin" / "zygisk-ptrace64", "zygisk-ptrace64"))
    entries.append((root / "bin" / "zygiskd64", "zygiskd64"))
    entries.sort(key=lambda item: (_sort_key_path(item[0]), item[1].encode("utf-8")))

    buf = bytearray()
    for real, virtual_name in entries:
        if not real.is_file():
            continue
        buf.extend(file_sign_data(virtual_name, real))

    write_signature(root / "machikado.arm64", bytes(buf), seed, public_key)
    print("  Signed machikado.arm64")


def sign_misaki(root: Path, seed: bytes, public_key: bytes) -> None:
    files = [p for p in _walk_files(root) if p.name != "misaki.sig"]
    files.sort(key=_sort_key_path)

    buf = bytearray()
    for path in files:
        buf.extend(file_sign_data(path.name, path))

    write_signature(root / "misaki.sig", bytes(buf), seed, public_key)
    print("  Signed misaki.sig")


def no_sign(root: Path) -> None:
    print("No private_key and public_key found, this build will not be signed")
    (root / "machikado.arm64").write_bytes(b"")
    compute_sha256_hashes(root)
    (root / "misaki.sig").write_bytes(b"")


def self_test() -> None:
    # RFC 8032 Section 7.1 TEST 1 (empty message)
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    expected_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    _, _, pk = _ed25519_keypair(seed)
    assert pk == expected_pk, "Ed25519 public key mismatch"
    assert ed25519_sign(seed, b"") == expected_sig, "Ed25519 signature mismatch"

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        f = d / "a.bin"
        f.write_bytes(b"hello")
        assert file_sign_data("a.bin", f) == b"a.bin\x00" + struct.pack("<Q", 5) + b"hello"
        sig_path = d / "out.sig"
        write_signature(sig_path, b"data", seed, pk)
        raw = sig_path.read_bytes()
        assert len(raw) == 96 and raw[64:] == pk

    print("sign.py: self-test passed")


def main() -> int:
    argv = sys.argv[1:]
    if argv == ["--self-test"]:
        self_test()
        return 0
    if len(argv) == 2 and argv[0] == "--no-sign":
        no_sign(Path(argv[1]))
        return 0
    if len(argv) == 3:
        root = Path(argv[0])
        seed = Path(argv[1]).read_bytes()
        pub = Path(argv[2]).read_bytes()
        _ed25519_keypair(seed)
        print("=== Guards the peace of Machikado ===")
        sign_machikado(root, seed, pub)
        compute_sha256_hashes(root)
        print("===   At the kitsune's wedding   ===")
        sign_misaki(root, seed, pub)
        return 0

    print("Usage: sign.py <module_dir> <private_key> <public_key>", file=sys.stderr)
    print("       sign.py --no-sign <module_dir>", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
