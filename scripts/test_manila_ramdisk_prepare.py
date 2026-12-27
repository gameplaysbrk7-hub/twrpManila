#!/usr/bin/env python3
"""Simulate the manila BOARD_RECOVERY_IMAGE_PREPARE ramdisk boundary steps."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
DEVICE = ROOT / "device" / "motorola" / "manila"
STOCK_ROOT = ROOT / "unpacked" / "stock" / "vendor_boot" / "frag0_unnamed" / "root"

# Support both the local recon layout (refs/twrp12) and a freshly synced AOSP
# workspace in GitHub Actions (bootable/recovery).
if (ROOT / "bootable" / "recovery").is_dir():
    TWRP_ETC = ROOT / "bootable" / "recovery" / "etc"
else:
    TWRP_ETC = (
        ROOT
        / "refs"
        / "twrp12"
        / "recovery_src"
        / "android_bootable_recovery-android-12.1"
        / "etc"
    )
TWRP_REF_INIT_RC = TWRP_ETC / "init.rc"
TWRP_REF_SERVICEMANAGER_RC = TWRP_ETC / "init" / "servicemanager.rc"
PY = sys.executable


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_stock_reader():
    """Read stock vendor-ramdisk files from recon output or the prebuilt LZ4."""
    if STOCK_ROOT.is_dir():
        return lambda relative: (STOCK_ROOT / relative).read_bytes()

    verifier = load_module(
        "verify_built_vendor_boot_stock_reader",
        DEVICE / "tools" / "verify_built_vendor_boot.py",
    )
    stock_lz4 = DEVICE / "prebuilt" / "vendor_ramdisk_stock.lz4"
    if not stock_lz4.is_file():
        raise SystemExit(f"missing stock vendor ramdisk prebuilt: {stock_lz4}")
    raw = verifier.lz4_legacy_decompress(stock_lz4.read_bytes())
    _, final = verifier.parse_cpio(raw)

    def read(relative: str) -> bytes:
        entry = final.get(relative)
        if entry is None:
            raise SystemExit(f"stock vendor ramdisk is missing {relative}")
        return entry[1]

    return read


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"OK   {message}")


def main() -> int:
    prep = load_module(
        "prepare_recovery_ramdisks",
        DEVICE / "tools" / "prepare_recovery_ramdisks.py",
    )
    stock_read = make_stock_reader()

    with tempfile.TemporaryDirectory(prefix="manila_prepare_") as tmp:
        tmp_path = Path(tmp)
        vendor_root = tmp_path / "vendor_ramdisk"
        recovery_root = tmp_path / "recovery_root"
        vendor_root.mkdir()
        recovery_root.mkdir()

        # ---- Simulate the extracted stock vendor ramdisk -------------------
        for rel in prep.STOCK_SERVICE_CONTEXTS:
            (vendor_root / rel).write_text("stock service context\n")
        for rel in prep.STOCK_AIDL_BOOT_HAL_SHA256:
            dst = vendor_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(stock_read(rel))
        stock_boot_hal_impl = vendor_root / prep.BOOT_HAL_IMPL
        stock_boot_hal_impl.parent.mkdir(parents=True, exist_ok=True)
        stock_boot_hal_impl.write_bytes(stock_read(prep.BOOT_HAL_IMPL))
        stock_servicemanager_rc = vendor_root / prep.STOCK_SERVICEMANAGER_RC
        stock_servicemanager_rc.parent.mkdir(parents=True, exist_ok=True)
        stock_servicemanager_rc.write_bytes(
            stock_read(prep.STOCK_SERVICEMANAGER_RC)
        )
        stock_init_rc = vendor_root / prep.STOCK_VENDOR_INIT_RC
        stock_init_rc.parent.mkdir(parents=True, exist_ok=True)
        stock_init_rc.write_bytes(stock_read(prep.STOCK_VENDOR_INIT_RC))
        (vendor_root / "product").mkdir()
        (vendor_root / "system_ext").mkdir()
        (vendor_root / "lib" / "modules").mkdir(parents=True)
        (vendor_root / "lib" / "modules" / prep.CHIPONE_MODULE).write_bytes(
            stock_read(f"lib/modules/{prep.CHIPONE_MODULE}")
        )
        (vendor_root / "lib" / "modules" / "modules.load.recovery").write_bytes(
            stock_read("lib/modules/modules.load.recovery")
        )
        for rel in prep.FIRST_STAGE_FSTABS:
            dst = vendor_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(stock_read(rel))
        for name in prep.STOCK_KEYMINT_LIBS:
            dst = vendor_root / "system" / "lib64" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(stock_read(f"system/lib64/{name}"))

        # ---- Simulate TARGET_RECOVERY_ROOT_OUT after the recovery/root copy -
        shutil.copytree(DEVICE / "recovery" / "root", recovery_root, dirs_exist_ok=True)
        for rel in prep.REQUIRED_TWRP_FILES:
            dst = recovery_root / rel
            if dst.exists():
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rel in {"system/bin/init", "system/bin/recovery"}:
                dst.write_bytes(b"\x7fELF" + b"\x00" * 64)
            elif rel == "system/etc/recovery.fstab":
                shutil.copyfile(DEVICE / "recovery.fstab", dst)
            elif rel == "prop.default":
                dst.write_bytes(
                    (
                        "\n".join(
                            [
                                "ro.build.version.security_patch=2025-01-05",
                                "ro.vendor.build.security_patch=2025-01-05",
                                "ro.build.version.release=13",
                                "ro.build.version.release_or_codename=13",
                                "ro.build.version.sdk=33",
                                "ro.product.model=test",
                            ]
                        )
                        + "\n"
                    ).encode("utf-8")
                )
            else:
                dst.write_bytes(b"placeholder\n")

        if not TWRP_REF_INIT_RC.is_file():
            raise SystemExit(f"missing TWRP reference init.rc: {TWRP_REF_INIT_RC}")
        recovery_init_rc = recovery_root / prep.TWRP_INIT_RC
        recovery_init_rc.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(TWRP_REF_INIT_RC, recovery_init_rc)

        # Simulate manila_boot_hal_recovery copying the TWRP-built Android
        # 12.1 boot control HAL implementation into the recovery root. The
        # synthetic bytes must not collide with the incompatible stock hash.
        recovery_boot_hal_impl = recovery_root / prep.BOOT_HAL_IMPL
        recovery_boot_hal_impl.parent.mkdir(parents=True, exist_ok=True)
        recovery_boot_hal_impl.write_bytes(
            b"\x7fELF" + b"\x00" * 8192 + prep.BOOT_HAL_IMPL_SYMBOL + b"\n"
        )

        if not TWRP_REF_SERVICEMANAGER_RC.is_file():
            raise SystemExit(
                "missing TWRP reference servicemanager.rc: "
                f"{TWRP_REF_SERVICEMANAGER_RC}"
            )
        recovery_servicemanager_rc = recovery_root / prep.TWRP_SERVICEMANAGER_RC
        recovery_servicemanager_rc.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(TWRP_REF_SERVICEMANAGER_RC, recovery_servicemanager_rc)

        # TWRP creates product/system_ext symlinks in the recovery root. On
        # Windows we cannot create symlinks without elevation, so represent
        # them as empty directories and emulate is_symlink()/unlink().
        fake_links = {
            recovery_root / "product",
            recovery_root / "system_ext",
        }
        (recovery_root / "product").mkdir()
        (recovery_root / "system_ext").mkdir()

        # ---- Run the real first-stage AVB disabler ------------------------
        result = subprocess.run(
            [
                PY,
                str(DEVICE / "tools" / "disable_first_stage_avb.py"),
                str(vendor_root),
                str(recovery_root),
            ],
            capture_output=True,
            text=True,
        )
        print(result.stdout, end="")
        if result.returncode != 0:
            print(result.stderr, file=sys.stderr)
            raise SystemExit("disable_first_stage_avb.py failed")
        for root in (vendor_root, recovery_root):
            for rel in prep.FIRST_STAGE_FSTABS:
                text = (root / rel).read_text(encoding="utf-8")
                require("avb=" not in text and "avb_keys" not in text,
                        f"AVB flags removed from {root.name}/{rel}")

        # ---- Run prepare_recovery_ramdisks.py with symlink emulation ------
        real_is_symlink = Path.is_symlink
        real_unlink = Path.unlink

        def fake_is_symlink(self: Path) -> bool:
            if self in fake_links:
                return True
            return real_is_symlink(self)

        def fake_unlink(self: Path, *args, **kwargs):
            if self in fake_links:
                os.rmdir(self)
                fake_links.discard(self)
                return None
            return real_unlink(self, *args, **kwargs)

        Path.is_symlink = fake_is_symlink
        Path.unlink = fake_unlink
        old_argv = sys.argv
        try:
            sys.argv = [
                "prepare_recovery_ramdisks.py",
                str(vendor_root),
                str(recovery_root),
            ]
            try:
                prep.main()
            except SystemExit as error:
                if error.code not in (None, 0):
                    raise
        finally:
            sys.argv = old_argv
            Path.is_symlink = real_is_symlink
            Path.unlink = real_unlink

        # ---- Assertions ---------------------------------------------------
        require(not fake_links, "TWRP product/system_ext symlinks were removed")
        require((vendor_root / "product").is_dir()
                and not (vendor_root / "product").is_symlink(),
                "stock product mount point preserved")
        require((vendor_root / "system_ext").is_dir()
                and not (vendor_root / "system_ext").is_symlink(),
                "stock system_ext mount point preserved")
        require(not (recovery_root / "product").exists()
                and not (recovery_root / "system_ext").exists(),
                "recovery root no longer shadows product/system_ext")
        for name in prep.STOCK_KEYMINT_LIBS:
            relative = f"{prep.STOCK_KEYMINT_LIB_DIR}/{name}"
            copied = recovery_root / relative
            require(copied.is_file(),
                    f"stock {name} copied into recovery root at {relative}")
            require(copied.read_bytes() == stock_read(f"system/lib64/{name}"),
                    f"stock {name} bytes preserved at {relative}")
            require(hashlib.sha256(copied.read_bytes()).hexdigest()
                    == prep.EXPECTED_PAYLOAD_SHA256[relative],
                    f"stock {name} hash pinned at {relative}")
            require((vendor_root / "system" / "lib64" / name).is_file(),
                    f"stock vendor {name} retained in vendor ramdisk")
        for rel in prep.STOCK_SERVICE_CONTEXTS:
            require(not (vendor_root / rel).exists(),
                    f"removed stock service contexts file {rel}")
        for rel in prep.STOCK_AIDL_BOOT_HAL_SHA256:
            require(not (vendor_root / rel).exists(),
                    f"removed stock AIDL boot HAL file {rel}")
        require(not stock_boot_hal_impl.exists(),
                "removed stock Android 13 HIDL boot HAL impl from vendor ramdisk")
        require(recovery_boot_hal_impl.is_file() and
                recovery_boot_hal_impl.read_bytes()[:4] == b"\x7fELF" and
                prep.BOOT_HAL_IMPL_SYMBOL in recovery_boot_hal_impl.read_bytes(),
                "TWRP-built boot control HAL impl present in recovery root")
        require(hashlib.sha256(recovery_boot_hal_impl.read_bytes()).hexdigest() !=
                prep.STOCK_BOOT_HAL_IMPL_SHA256,
                "recovery boot HAL impl is not the incompatible stock build")
        require(not stock_servicemanager_rc.exists(),
                "removed duplicate stock servicemanager.recovery.rc from vendor ramdisk")
        require(not (recovery_root / prep.STOCK_SERVICEMANAGER_RC).exists(),
                "no duplicate stock servicemanager.recovery.rc in recovery root")
        servicemanager_text = recovery_servicemanager_rc.read_text(encoding="utf-8")
        for marker in (
            "on init",
            "start servicemanager",
            "service servicemanager /system/bin/servicemanager",
            "seclabel u:r:recovery:s0",
        ):
            require(marker in servicemanager_text,
                    f"TWRP servicemanager.rc contains {marker!r}")
        require(stock_init_rc.is_file(),
                "stock vendor init.rc retained in vendor ramdisk")
        stock_hash = hashlib.sha256(stock_init_rc.read_bytes()).hexdigest()
        require(stock_hash == prep.STOCK_VENDOR_INIT_RC_SHA256,
                "stock vendor init.rc hash preserved")
        require(recovery_init_rc.is_file() and
                recovery_init_rc.stat().st_size > 4096,
                "TWRP init.rc present in recovery root")
        require("import /init.recovery.service.rc" in
                recovery_init_rc.read_text(encoding="utf-8"),
                "TWRP init.rc markers preserved in recovery root")
        usb_stub = recovery_root / "init.recovery.usb.rc"
        require(usb_stub.is_file(), "init.recovery.usb.rc stub present")
        active_usb_lines = [
            line for line in usb_stub.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        require(not active_usb_lines,
                "init.recovery.usb.rc stub is comment-only")
        common_rc = (recovery_root / "init.recovery.common.rc").read_text(
            encoding="utf-8"
        )
        require("service healthd" not in common_rc and
                "start healthd" not in common_rc,
                "healthd service removed from common rc")
        require("create_splloader_dual_slot_byname_path" not in common_rc and
                "create_spl_link_recovery" not in common_rc,
                "invalid splloader service removed from common rc")
        require("clear_bcb" not in common_rc and
                "ro.twrp.fastbootd" not in common_rc,
                "redundant clear_bcb init service removed; TWRP clears BCB directly")
        require(common_rc.count("on early-init") == 1,
                "init.recovery.common.rc has a single on early-init section")
        bootmode_section = common_rc.split(
            "on property:ro.bootmode=recovery", 1
        )[1].split("on property:sys.usb.config=mtp,adb", 1)[0]
        require("clear_bcb" not in bootmode_section,
                "clear_bcb no longer races the bootmode property trigger")
        require("sys.usb.config=none && property:sys.usb.configfs=1" in
                common_rc and "configs/b.1/f2" in common_rc,
                "sys.usb.config=none f2 removal preserved")

        bad_rc = tmp_path / "bad.init.rc"
        bad_rc.write_bytes(
            (
                "on early-init\n    class main\n    user shell\n"
                "    group system root\n"
            ).encode("utf-8")
        )
        try:
            prep.validate_common_rc(bad_rc)
        except SystemExit as error:
            require("service option 'class' is not valid inside action" in str(error),
                    "init grammar rejects service options inside an on section")
        else:
            raise SystemExit("init grammar accepted service options in an on section")

        duplicate_early = tmp_path / "duplicate-early.init.rc"
        duplicate_early.write_bytes(
            (
                "on early-init\n    mkdir /one\n\n"
                "on early-init\n    mkdir /two\n"
            ).encode("utf-8")
        )
        try:
            prep.validate_common_rc(duplicate_early)
        except SystemExit as error:
            require("exactly one 'on early-init' section" in str(error),
                    "init grammar rejects duplicate on early-init sections")
        else:
            raise SystemExit("init grammar accepted duplicate on early-init sections")
        for rel, expected_hash in {
            "system/etc/init/snapuserd.rc": (
                "3a6966f87823b2726a231e7244adf78ad91d581bf4e8b1580630ebb82cc6c498"
            ),
        }.items():
            actual = hashlib.sha256(
                (recovery_root / rel).read_bytes()
            ).hexdigest()
            require(actual == expected_hash, f"stock service rc hash {rel}")
        actual = hashlib.sha256(recovery_servicemanager_rc.read_bytes()).hexdigest()
        expected = hashlib.sha256(TWRP_REF_SERVICEMANAGER_RC.read_bytes()).hexdigest()
        require(actual == expected, "TWRP servicemanager.rc bytes preserved")

        props = (recovery_root / "prop.default").read_text(encoding="utf-8").splitlines()
        for key, expected in {
            "ro.build.version.security_patch": prep.BUILD_SECURITY_PATCH,
            "ro.vendor.build.security_patch": prep.VENDOR_SECURITY_PATCH,
            "ro.build.version.release": prep.ANDROID_RELEASE,
            "ro.build.version.release_or_codename": prep.ANDROID_RELEASE,
            "ro.build.version.sdk": prep.ANDROID_SDK,
        }.items():
            matches = [line for line in props if line.startswith(key + "=")]
            require(matches == [f"{key}={expected}"],
                    f"prop.default {key}={expected}")
        require(any(line == "ro.product.model=test" for line in props),
                "unrelated prop.default lines preserved")

        module_list = (
            vendor_root / "lib" / "modules" / "modules.load.recovery"
        ).read_text(encoding="utf-8").splitlines()
        require(module_list.count(prep.CHIPONE_MODULE) == 1,
                "chipone_tddi_spi_ts.ko added exactly once to modules.load.recovery")
        original = stock_read("lib/modules/modules.load.recovery").decode(
            "utf-8"
        ).splitlines()
        require(module_list[:len(original)] == original,
                "stock modules.load.recovery order preserved")
        require(module_list[-1] == prep.CHIPONE_MODULE,
                "chipone module appended at the end of modules.load.recovery")

        for rel in prep.REGULAR_FILES_0644 + prep.INIT_FILES_0750:
            data = (recovery_root / rel).read_bytes()
            require(len(data) > 0 or rel.endswith(".rc"),
                    f"regular file retained: {rel}")
        require(
            not (set(prep.INIT_FILES_0750) & set(prep.REGULAR_FILES_0644)),
            "init rc mode lists are disjoint",
        )
        for rel in prep.INIT_FILES_0750:
            require(
                "/" not in rel and rel.startswith("init"),
                f"top-level init file uses fs_config 0750: {rel}",
            )
        if os.name == "posix":
            for rel in prep.EXECUTABLES_0755:
                mode = (recovery_root / rel).stat().st_mode & 0o777
                require(mode == 0o755, f"mode 0755: {rel}")
            for rel in prep.INIT_FILES_0750:
                mode = (recovery_root / rel).stat().st_mode & 0o777
                require(mode == 0o750, f"mode 0750: {rel}")
            for rel in prep.REGULAR_FILES_0644:
                mode = (recovery_root / rel).stat().st_mode & 0o777
                require(mode == 0o644, f"mode 0644: {rel}")
            for rel in prep.DEVICE_DIRS_0755:
                mode = (recovery_root / rel).stat().st_mode & 0o777
                require(mode == 0o755, f"directory mode 0755: {rel}")

        bad_vendor = tmp_path / "bad_vendor"
        bad_recovery = tmp_path / "bad_recovery"
        (bad_vendor / "system" / "lib64").mkdir(parents=True)
        (bad_recovery / prep.STOCK_KEYMINT_LIB_DIR).mkdir(parents=True)
        for name in prep.STOCK_KEYMINT_LIBS:
            (bad_vendor / "system" / "lib64" / name).write_bytes(b"\0" * 4096)
        try:
            prep.install_stock_keymint_libs(bad_vendor, bad_recovery)
        except SystemExit as error:
            require("unexpected stock" in str(error),
                    "stock keymint lib hash mismatch is rejected")
        else:
            raise SystemExit("stock keymint lib hash mismatch was accepted")

    print("\nPASS: simulated manila BOARD_RECOVERY_IMAGE_PREPARE succeeded.")
    caches = list(DEVICE.rglob("__pycache__")) + list(DEVICE.rglob("*.pyc"))
    if caches:
        raise SystemExit(f"test wrote bytecode artifacts into device tree: {caches}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
