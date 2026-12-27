#!/usr/bin/env python3
"""Verify the packaged manila recovery ramdisk inside a built vendor_boot.img.

Run after a real TWRP build. The script decodes the legacy LZ4 vendor ramdisk,
parses the cpio archive (applying the same last-entry-wins overlay the kernel
initramfs unpacker uses), and checks the TWRP/manila boundary invariants that
the synthetic ramdisk test cannot observe in a packaged image.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import stat
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

TOOLS_DIR = Path(__file__).resolve().parent
VNDRBOOT_MAGIC = b"VNDRBOOT"
LEGACY_LZ4_MAGIC = 0x184C2102
CPIO_MAGICS = (b"070701", b"070702")
MAX_LZ4_BLOCK_OUTPUT = 8 * 1024 * 1024
MAX_RAMDISK_SIZE = 192 * 1024 * 1024
CPIO_HEADER_SIZE = 110


def load_prepare_module():
    spec = importlib.util.spec_from_file_location(
        "manila_prepare_recovery_ramdisks",
        TOOLS_DIR / "prepare_recovery_ramdisks.py",
    )
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load prepare_recovery_ramdisks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def lz4_block_decompress(src: bytes) -> bytes:
    """Decode one raw LZ4 block produced by the LZ4 legacy frame format."""
    out = bytearray()
    index = 0
    size = len(src)
    while index < size:
        token = src[index]
        index += 1
        literal_len = token >> 4
        if literal_len == 15:
            while True:
                if index >= size:
                    raise ValueError("truncated literal length in LZ4 block")
                extra = src[index]
                index += 1
                literal_len += extra
                if extra != 255:
                    break
        if index + literal_len > size:
            raise ValueError("literal run overruns LZ4 block")
        if len(out) + literal_len > MAX_LZ4_BLOCK_OUTPUT:
            raise ValueError("LZ4 block expands beyond 8 MiB")
        out += src[index:index + literal_len]
        index += literal_len
        if index == size:
            break
        if index + 2 > size:
            raise ValueError("truncated match offset in LZ4 block")
        offset = src[index] | (src[index + 1] << 8)
        index += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"invalid LZ4 match offset {offset}")
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                if index >= size:
                    raise ValueError("truncated match length in LZ4 block")
                extra = src[index]
                index += 1
                match_len += extra
                if extra != 255:
                    break
        if len(out) + match_len > MAX_LZ4_BLOCK_OUTPUT:
            raise ValueError("LZ4 block expands beyond 8 MiB")
        start = len(out) - offset
        if offset >= match_len:
            out += out[start:start + match_len]
        else:
            pattern = bytes(out[start:])
            repeats, remainder = divmod(match_len, offset)
            out += pattern * repeats + pattern[:remainder]
    return bytes(out)


def lz4_legacy_decompress(data: bytes) -> bytes:
    """Decode a complete legacy LZ4 frame (magic 0x184C2102)."""
    if len(data) < 4 or struct.unpack_from("<I", data, 0)[0] != LEGACY_LZ4_MAGIC:
        raise ValueError("vendor ramdisk is not a legacy LZ4 frame")
    offset = 4
    chunks: list[bytes] = []
    total = 0
    while offset < len(data):
        if offset + 4 > len(data):
            raise ValueError("truncated LZ4 legacy block size")
        block_size = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if block_size == 0:
            raise ValueError("zero-sized LZ4 legacy block")
        if offset + block_size > len(data):
            raise ValueError("truncated LZ4 legacy block payload")
        block = lz4_block_decompress(data[offset:offset + block_size])
        offset += block_size
        total += len(block)
        if total > MAX_RAMDISK_SIZE:
            raise ValueError("vendor ramdisk exceeds sanity size limit")
        chunks.append(block)
    if offset != len(data):
        raise ValueError("trailing bytes after LZ4 legacy blocks")
    if not chunks:
        raise ValueError("empty LZ4 legacy frame")
    return b"".join(chunks)


def normalize_cpio_name(raw_name: str) -> str:
    if raw_name.startswith("./"):
        name = raw_name[2:]
    elif raw_name.startswith("/"):
        raise ValueError(f"absolute cpio path is not allowed: {raw_name!r}")
    else:
        name = raw_name
    if not name:
        raise ValueError(f"invalid empty cpio path from {raw_name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"invalid cpio path: {raw_name!r}")
    return name


def parse_cpio(data: bytes) -> tuple[list[tuple[str, int, bytes]], dict[str, tuple[int, bytes]]]:
    """Parse a newc cpio archive and return (ordered entries, last-wins map)."""
    ordered: list[tuple[str, int, bytes]] = []
    final: dict[str, tuple[int, bytes]] = {}
    offset = 0
    found_trailer = False
    while offset + CPIO_HEADER_SIZE <= len(data):
        header = data[offset:offset + CPIO_HEADER_SIZE]
        if header[:6] not in CPIO_MAGICS:
            raise ValueError(
                f"bad cpio header magic at offset {offset}: {header[:16]!r}"
            )
        try:
            fields = [
                int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)
            ]
        except ValueError as error:
            raise ValueError(f"non-hex cpio header field at {offset}") from error
        mode = fields[1]
        file_size = fields[6]
        name_size = fields[11]
        if name_size < 1:
            raise ValueError(f"invalid cpio name size at offset {offset}")
        name_start = offset + CPIO_HEADER_SIZE
        name_end = name_start + name_size
        if name_end > len(data):
            raise ValueError("truncated cpio entry name")
        raw_name_bytes = data[name_start:name_end]
        if raw_name_bytes[-1:] != b"\0":
            raise ValueError("unterminated cpio entry name")
        raw_name = raw_name_bytes[:-1].decode("utf-8", errors="surrogateescape")
        data_start = (name_end + 3) & ~3
        data_end = data_start + file_size
        if data_end > len(data):
            raise ValueError(f"truncated cpio entry data for {raw_name!r}")
        payload = bytes(data[data_start:data_end])
        next_offset = (data_end + 3) & ~3
        if raw_name == "TRAILER!!!":
            found_trailer = True
            offset = next_offset
            break
        name = normalize_cpio_name(raw_name)
        ordered.append((name, mode, payload))
        final[name] = (mode, payload)
        offset = next_offset
    if not found_trailer:
        raise ValueError("cpio archive is missing TRAILER!!!")
    return ordered, final


def extract_vendor_ramdisk(image: bytes, prep) -> tuple[bytes, int]:
    if len(image) < 2128 or image[:8] != VNDRBOOT_MAGIC:
        raise ValueError("not a vendor_boot image or header too small")
    header_version, page_size, _, _, ramdisk_size = struct.unpack_from(
        "<5I", image, 8
    )
    if header_version != 4 or page_size != 4096:
        raise ValueError(
            f"unexpected vendor_boot header_version={header_version} "
            f"page_size={page_size}"
        )
    if ramdisk_size == 0 or page_size + ramdisk_size > len(image):
        raise ValueError(
            f"vendor ramdisk size {ramdisk_size} is outside the image"
        )
    compressed = image[page_size:page_size + ramdisk_size]
    return compressed, ramdisk_size


class Checks:
    def __init__(self) -> None:
        self.failures: list[str] = []

    def require(self, condition: bool, message: str) -> bool:
        if not condition:
            self.failures.append(message)
            print(f"FAIL {message}")
        return condition

    def ok(self, message: str) -> None:
        print(f"OK   {message}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify the packaged ramdisk inside manila vendor_boot.img"
    )
    parser.add_argument("image", type=Path)
    parser.add_argument(
        "--device-dir",
        type=Path,
        default=TOOLS_DIR.parent,
        help="path to device/motorola/manila",
    )
    parser.add_argument(
        "--recovery-root",
        type=Path,
        default=None,
        help="built recovery root (out/target/product/manila/recovery/root)",
    )
    parser.add_argument(
        "--impl-from",
        type=Path,
        default=None,
        help="built android.hardware.boot@1.2-impl shared library",
    )
    args = parser.parse_args()

    prep = load_prepare_module()
    checks = Checks()
    device_dir = args.device_dir.resolve()
    recovery_root = args.recovery_root.resolve() if args.recovery_root else None
    recovery_files_root = device_dir / "recovery" / "root"

    if not args.image.is_file():
        raise SystemExit(f"vendor_boot image not found: {args.image}")
    image = args.image.read_bytes()

    compressed, ramdisk_size = extract_vendor_ramdisk(image, prep)
    try:
        ramdisk = lz4_legacy_decompress(compressed)
        ordered, final = parse_cpio(ramdisk)
    except ValueError as error:
        raise SystemExit(f"FAIL vendor ramdisk decode: {error}")

    print(
        f"INFO vendor_boot image: {args.image} ({len(image)} bytes), "
        f"compressed ramdisk {ramdisk_size} bytes, "
        f"uncompressed {len(ramdisk)} bytes"
    )
    all_paths = [name for name, _, _ in ordered]
    duplicates = len(all_paths) - len(set(all_paths))
    print(
        f"INFO cpio entries: {len(ordered)}, unique paths: {len(final)}, "
        f"overlay entries: {duplicates}"
    )

    # ---- Final-file helpers -------------------------------------------------
    def regular(name: str, minimum: int = 1) -> tuple[int, bytes] | None:
        entry = final.get(name)
        if entry is None:
            checks.require(False, f"required file missing from ramdisk: {name}")
            return None
        mode, payload = entry
        if not stat.S_ISREG(mode):
            checks.require(
                False,
                f"required path is not a regular file in ramdisk: {name} "
                f"(mode {oct(mode)})",
            )
            return None
        if len(payload) < minimum:
            checks.require(
                False,
                f"required file is too small in ramdisk: {name} "
                f"({len(payload)} < {minimum})",
            )
            return None
        return mode, payload

    def require_text(name: str, markers: tuple[str, ...]) -> str | None:
        entry = regular(name)
        if entry is None:
            return None
        text = entry[1].decode("utf-8", errors="replace")
        for marker in markers:
            checks.require(
                marker in text,
                f"{name} is missing marker {marker!r}",
            )
        return text

    # ---- Removed stock files must not exist anywhere in the archive --------
    for name, expected_hash in prep.STOCK_AIDL_BOOT_HAL_SHA256.items():
        checks.require(
            name not in final and name not in all_paths,
            f"removed stock AIDL boot HAL file still packaged: {name}",
        )
    for name in prep.STOCK_SERVICE_CONTEXTS:
        checks.require(
            name not in final and name not in all_paths,
            f"removed stock service-context file still packaged: {name}",
        )
    checks.require(
        prep.STOCK_SERVICEMANAGER_RC not in final
        and prep.STOCK_SERVICEMANAGER_RC not in all_paths,
        "removed duplicate stock servicemanager.recovery.rc still packaged",
    )

    # ---- Stock payload hashes ----------------------------------------------
    for name, expected_hash in prep.EXPECTED_PAYLOAD_SHA256.items():
        entry = regular(name)
        if entry is None:
            continue
        actual = hashlib.sha256(entry[1]).hexdigest()
        checks.require(
            actual == expected_hash,
            f"packaged payload SHA-256 mismatch for {name}: "
            f"{actual} != {expected_hash}",
        )

    # ---- TWRP-init / servicemanager overrides ------------------------------
    init_rc = regular(prep.TWRP_INIT_RC)
    if init_rc is not None:
        init_hash = hashlib.sha256(init_rc[1]).hexdigest()
        init_text = init_rc[1].decode("utf-8", errors="replace")
        checks.require(
            init_hash != prep.STOCK_VENDOR_INIT_RC_SHA256,
            "packaged init.rc is still the stock Android 13 vendor init.rc",
        )
        for marker in (
            "import /init.recovery.usb.rc",
            "import /init.recovery.${ro.hardware}.rc",
            "on early-init",
        ):
            checks.require(
                marker in init_text,
                f"packaged TWRP init.rc is missing expected marker {marker!r}",
            )
        if recovery_root is not None:
            built = recovery_root / prep.TWRP_INIT_RC
            checks.require(
                built.is_file() and built.read_bytes() == init_rc[1],
                f"packaged {prep.TWRP_INIT_RC} does not match built recovery root",
            )
        checks.ok("packaged TWRP init.rc override")

    sm_entry = regular(prep.TWRP_SERVICEMANAGER_RC)
    if sm_entry is not None:
        sm_text = sm_entry[1].decode("utf-8", errors="replace")
        for marker in (
            "service servicemanager /system/bin/servicemanager",
            "seclabel u:r:recovery:s0",
            "start servicemanager",
        ):
            checks.require(
                marker in sm_text,
                f"packaged servicemanager.rc is missing {marker!r}",
            )
        checks.require(
            all_paths.count(prep.TWRP_SERVICEMANAGER_RC) == 1,
            "packaged servicemanager.rc appears more than once",
        )
        if recovery_root is not None:
            built = recovery_root / prep.TWRP_SERVICEMANAGER_RC
            checks.require(
                built.is_file() and built.read_bytes() == sm_entry[1],
                f"packaged {prep.TWRP_SERVICEMANAGER_RC} does not match "
                "built recovery root",
            )
        checks.ok("packaged TWRP servicemanager.rc")

    # ---- Boot HAL service and implementation --------------------------------
    impl = regular(prep.BOOT_HAL_IMPL, minimum=4096)
    if impl is not None:
        impl_hash = hashlib.sha256(impl[1]).hexdigest()
        checks.require(
            impl[1][:4] == b"\x7fELF",
            "packaged boot HAL impl is not ELF",
        )
        checks.require(
            impl_hash != prep.STOCK_BOOT_HAL_IMPL_SHA256,
            "packaged boot HAL impl is still the incompatible stock Android 13 "
            "build",
        )
        checks.require(
            prep.BOOT_HAL_IMPL_SYMBOL in impl[1],
            "packaged boot HAL impl is missing HIDL_FETCH_IBootControl",
        )
        checks.require(
            all_paths.count(prep.BOOT_HAL_IMPL) == 1,
            "boot HAL impl appears more than once in the vendor ramdisk",
        )
        if args.impl_from is not None:
            built_impl = args.impl_from.resolve()
            checks.require(
                built_impl.is_file(),
                f"built boot HAL impl not found: {built_impl}",
            )
            if built_impl.is_file():
                built_hash = hashlib.sha256(built_impl.read_bytes()).hexdigest()
                checks.require(
                    impl_hash == built_hash,
                    f"packaged boot HAL impl SHA-256 {impl_hash} does not "
                    f"match TWRP-built impl {built_hash}",
                )
                checks.ok(f"packaged boot HAL impl matches TWRP build ({impl_hash})")

    for name in (
        "system/bin/android.hardware.boot@1.2-service",
        "system/bin/init",
        "system/bin/recovery",
    ):
        entry = regular(name, minimum=4096)
        if entry is not None:
            checks.require(
                entry[1][:4] == b"\x7fELF",
                f"packaged binary is not ELF: {name}",
            )
            checks.require(
                bool(entry[0] & 0o111),
                f"packaged binary is not executable: {name} (mode {oct(entry[0])})",
            )
    require_text(
        "system/etc/init/android.hardware.boot@1.2-service.rc",
        (
            "service boot-hal-1-2 /system/bin/android.hardware.boot@1.2-service",
            "android.hardware.boot@1.2::IBootControl default",
            "seclabel u:r:recovery:s0",
        ),
    )
    require_text(
        "vendor/etc/vintf/manifest/android.hardware.boot@1.2.xml",
        ("@1.2::IBootControl/default",),
    )

    # ---- Device-owned recovery root files -----------------------------------
    device_files = sorted(
        path.relative_to(recovery_files_root).as_posix()
        for path in recovery_files_root.rglob("*")
        if path.is_file()
    )
    for relative in device_files:
        entry = final.get(relative)
        if entry is None:
            checks.require(False, f"device recovery file missing: {relative}")
            continue
        mode, payload = entry
        if not stat.S_ISREG(mode):
            checks.require(False, f"device recovery path is not regular: {relative}")
            continue
        expected_mode = None
        if relative in prep.EXECUTABLES_0755:
            expected_mode = 0o755
        elif relative in prep.INIT_FILES_0750:
            expected_mode = 0o750
        elif relative in prep.REGULAR_FILES_0644:
            expected_mode = 0o644
        if expected_mode is not None:
            actual_mode = stat.S_IMODE(mode)
            checks.require(
                actual_mode == expected_mode,
                f"unexpected mode for {relative}: {oct(actual_mode)} != "
                f"{oct(expected_mode)}",
            )
        if relative in prep.FIRST_STAGE_FSTABS:
            text = payload.decode("utf-8", errors="replace")
            checks.require(
                "avb=" not in text and "avb_keys" not in text and "atgc" not in text,
                f"AVB/atgc flags remain in packaged first-stage fstab: {relative}",
            )
        if recovery_root is not None:
            built = recovery_root / relative
            checks.require(
                built.is_file() and built.read_bytes() == payload,
                f"packaged {relative} does not match built recovery root",
            )
        elif relative not in prep.FIRST_STAGE_FSTABS:
            source = recovery_files_root / relative
            checks.require(
                payload == source.read_bytes(),
                f"packaged {relative} differs from device recovery/root copy",
            )
    checks.ok(f"packaged {len(device_files)} device recovery-root files")

    # ---- Stock libbase/libc++ copied into manila-keymint -------------------
    for name in prep.STOCK_KEYMINT_LIBS:
        relative = f"{prep.STOCK_KEYMINT_LIB_DIR}/{name}"
        entry = regular(relative, minimum=4096)
        if entry is None:
            continue
        actual_mode = stat.S_IMODE(entry[0])
        checks.require(
            actual_mode == 0o644,
            f"unexpected mode for {relative}: {oct(actual_mode)} != 0o644",
        )
        checks.require(
            all_paths.count(relative) == 1,
            f"stock KeyMint library appears more than once: {relative}",
        )
        if recovery_root is not None:
            built = recovery_root / relative
            checks.require(
                built.is_file() and built.read_bytes() == entry[1],
                f"packaged {relative} does not match built recovery root",
            )
    checks.ok("packaged stock libbase/libc++ KeyMint ABI libraries")

    # ---- init rc grammar and required semantics -----------------------------
    def parse_rc(name: str):
        entry = regular(name)
        if entry is None:
            return None
        text = entry[1].decode("utf-8")
        try:
            return prep.check_init_grammar(text, f"packaged {name}")
        except ValueError as error:
            checks.require(False, str(error))
            return None

    common = parse_rc("init.recovery.common.rc")
    if common is not None:
        checks.require(
            common["early_init_sections"] == 1,
            "packaged init.recovery.common.rc must have exactly one "
            f"on early-init section, found {common['early_init_sections']}",
        )
        checks.require(
            bool(common["actions"]),
            "packaged init.recovery.common.rc has no actions",
        )
        checks.ok("packaged init.recovery.common.rc grammar")

    wrapper = parse_rc("init.recovery.ums9620_2h10.rc")
    if wrapper is not None:
        checks.require(
            wrapper["early_init_sections"] == 1,
            "packaged init.recovery.ums9620_2h10.rc must have exactly one "
            f"on early-init section, found {wrapper['early_init_sections']}",
        )
        for expected_service in (
            "manila-keymint",
            "manila-rpmbproxy",
            "manila-nsproxy",
            "manila-tee-rpc",
            "manila-tsupplicant",
            "manila-gatekeeper",
        ):
            checks.require(
                expected_service in wrapper["services"],
                f"packaged wrapper rc lacks service {expected_service}",
            )
        for action in wrapper["actions"]:
            for command in action["commands"]:
                if command[0] == "start":
                    checks.require(
                        command[1] in wrapper["services"],
                        f"packaged wrapper rc starts undeclared service "
                        f"{command[1]!r}",
                    )
        checks.ok("packaged wrapper init rc grammar and services")

    fallback = parse_rc("init.recovery.ums9620.rc")
    if fallback is not None:
        checks.require(
            fallback["imports"] == ["/init.recovery.common.rc"],
            "packaged fallback init.recovery.ums9620.rc must import "
            "/init.recovery.common.rc",
        )
        checks.require(
            fallback["early_init_sections"] == 0,
            "packaged fallback init rc should not define early-init",
        )

    usb_stub = regular("init.recovery.usb.rc")
    if usb_stub is not None:
        active = [
            line
            for line in usb_stub[1].decode("utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        checks.require(
            not active,
            "packaged init.recovery.usb.rc is not comment-only",
        )

    # ---- Prop overrides ------------------------------------------------------
    prop_entry = regular("prop.default")
    if prop_entry is not None:
        prop_text = prop_entry[1].decode("utf-8", errors="replace")
        prop_lines = set(prop_text.splitlines())
        for key, value in (
            ("ro.build.version.security_patch", prep.BUILD_SECURITY_PATCH),
            ("ro.vendor.build.security_patch", prep.VENDOR_SECURITY_PATCH),
            ("ro.build.version.release", prep.ANDROID_RELEASE),
            ("ro.build.version.release_or_codename", prep.ANDROID_RELEASE),
            ("ro.build.version.sdk", prep.ANDROID_SDK),
        ):
            checks.require(
                f"{key}={value}" in prop_lines,
                f"packaged prop.default missing {key}={value}",
            )

    # ---- Touch module + firmware --------------------------------------------
    modules_load = regular("lib/modules/modules.load.recovery")
    if modules_load is not None:
        checks.require(
            prep.CHIPONE_MODULE
            in modules_load[1].decode("utf-8", errors="replace").splitlines(),
            "packaged modules.load.recovery does not load the chipone touch "
            "module",
        )
    module_entry = regular(f"lib/modules/{prep.CHIPONE_MODULE}", minimum=1024)
    if module_entry is not None:
        checks.require(
            module_entry[1][:4] == b"\x7fELF",
            f"packaged {prep.CHIPONE_MODULE} is not an ELF kernel module",
        )
    for path in (
        "system/etc/firmware/chipone_firmware.bin",
        "system/etc/firmware/chipone_limit.bin",
        "lib/firmware/chipone_firmware.bin",
        "lib/firmware/chipone_limit.bin",
    ):
        regular(path)

    # ---- Mount points preserved as isolated stock directories --------------
    for mount_point in ("product", "system_ext"):
        entry = final.get(mount_point)
        checks.require(
            entry is not None and stat.S_ISDIR(entry[0]),
            f"packaged {mount_point} is not a directory mount point",
        )

    # ---- Final verdict ------------------------------------------------------
    print()
    if checks.failures:
        print(f"FAIL: {len(checks.failures)} packaged vendor ramdisk check(s) failed")
        return 1
    print("PASS: packaged manila vendor ramdisk passed all TWRP boundary checks.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
