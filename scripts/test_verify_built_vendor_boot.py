#!/usr/bin/env python3
"""Local tests for the packaged vendor_boot ramdisk verifier helpers."""

from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
DEVICE = ROOT / "device" / "motorola" / "manila"
STOCK_ROOT = ROOT / "unpacked" / "stock" / "vendor_boot" / "frag0_unnamed" / "root"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"OK   {message}")


def cpio_entry(name: str, mode: int, data: bytes, ino: int = 1) -> bytes:
    name_bytes = name.encode("utf-8") + b"\0"
    fields = (
        ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_bytes), 0
    )
    header = b"070701" + b"".join(f"{value:08x}".encode("ascii") for value in fields)
    body = header + name_bytes
    body += b"\0" * (-len(body) % 4)
    body += data
    body += b"\0" * (-len(body) % 4)
    return body


def main() -> int:
    verifier = load_module(
        "verify_built_vendor_boot",
        DEVICE / "tools" / "verify_built_vendor_boot.py",
    )

    # LZ4 block: literal-only sequence.
    require(
        verifier.lz4_block_decompress(b"\x50hello") == b"hello",
        "LZ4 block literal-only sequence decodes",
    )
    # LZ4 block: overlapping match offset 2, length 4.
    block = b"\x20ab\x02\x00"
    require(
        verifier.lz4_block_decompress(block) == b"ababab",
        "LZ4 block overlapping match decodes",
    )
    # LZ4 legacy frame with one literal-only block.
    payload = b"\x50hello"
    frame = (
        struct.pack("<I", 0x184C2102)
        + struct.pack("<I", len(payload))
        + payload
    )
    require(
        verifier.lz4_legacy_decompress(frame) == b"hello",
        "LZ4 legacy frame decodes",
    )
    try:
        verifier.lz4_legacy_decompress(frame + b"\x00")
    except ValueError:
        pass
    else:
        raise SystemExit("truncated trailing legacy LZ4 data was accepted")

    # CPIO newc: duplicate paths use last-entry-wins overlay semantics.
    archive = b"".join(
        [
            cpio_entry("product", 0o040755, b"", ino=1),
            cpio_entry("foo", 0o100644, b"first", ino=2),
            cpio_entry("./foo", 0o100644, b"second", ino=3),
            cpio_entry("TRAILER!!!", 0, b"", ino=0),
        ]
    )
    ordered, final = verifier.parse_cpio(archive)
    require(len(ordered) == 3, "cpio parser keeps ordered entries")
    require(final["foo"][1] == b"second", "cpio duplicate path is last-wins")
    require(final["product"][0] & 0o170000 == 0o040000, "cpio directory mode parsed")
    for bad_name in ("../escape", "/abs", "././x", "a//b"):
        try:
            verifier.normalize_cpio_name(bad_name)
        except ValueError:
            pass
        else:
            raise SystemExit(f"unsafe cpio name accepted: {bad_name!r}")

    # Real stock LZ4 legacy vendor ramdisk decode + cpio parse.
    stock_lz4 = DEVICE / "prebuilt" / "vendor_ramdisk_stock.lz4"
    require(stock_lz4.is_file(), "stock vendor ramdisk prebuilt present")
    raw = verifier.lz4_legacy_decompress(stock_lz4.read_bytes())
    require(len(raw) == 72050688, f"stock vendor ramdisk expands to {len(raw)} bytes")
    ordered, final = verifier.parse_cpio(raw)
    require(len(ordered) > 1000, f"stock vendor ramdisk has {len(ordered)} cpio entries")
    if STOCK_ROOT.is_dir():
        for relative in (
            "init.recovery.common.rc",
            "system/etc/init/hw/init.rc",
            "system/etc/ueventd.rc",
            "prop.default",
            "system/bin/init",
            "system/bin/recovery",
            "system/lib64/hw/android.hardware.boot@1.0-impl-1.2.so",
            "system/lib64/libbase.so",
            "system/lib64/libc++.so",
        ):
            require(
                final[relative][1] == (STOCK_ROOT / relative).read_bytes(),
                f"decoded stock cpio matches unpacked file {relative}",
            )
    else:
        print(
            "INFO unpacked stock reference tree absent; "
            "verified against the hash-pinned prebuilt LZ4 archive"
        )
    for relative in (
        "init.recovery.common.rc",
        "system/etc/init/hw/init.rc",
        "system/etc/ueventd.rc",
        "prop.default",
        "system/bin/init",
        "system/bin/recovery",
        "system/lib64/hw/android.hardware.boot@1.0-impl-1.2.so",
    ):
        require(relative in final, f"decoded stock cpio contains {relative}")
    require(
        final["init.recovery.common.rc"][0] & 0o777 == 0o750,
        "stock top-level init.recovery.common.rc is 0750 in the packed ramdisk",
    )
    stock_hash = verifier.hashlib.sha256(
        final["system/lib64/hw/android.hardware.boot@1.0-impl-1.2.so"][1]
    ).hexdigest()
    require(
        stock_hash == "0ab55530d0682aabf97404e01dfc176a9780bc53f92f15bbb682038e2549bb92",
        "decoded stock boot HAL impl matches hash-pinned incompatible build",
    )
    for relative, expected_hash in (
        (
            "system/lib64/libbase.so",
            "404b929eb577c19d8b072be4fa1073ad99d7fd2fbf43ea6ef977e694b8c0c584",
        ),
        (
            "system/lib64/libc++.so",
            "794eb8fafd7be35da3725e9ec0b15189c6f4f2544f5b78afd8a647dde5b69195",
        ),
    ):
        require(relative in final, f"decoded stock cpio contains {relative}")
        actual_hash = verifier.hashlib.sha256(final[relative][1]).hexdigest()
        require(
            actual_hash == expected_hash,
            f"decoded stock {relative} matches hash-pinned stock ABI library",
        )

    print("\nPASS: vendor boot ramdisk verifier helpers.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
