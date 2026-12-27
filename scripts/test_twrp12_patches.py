#!/usr/bin/env python3
"""Validate the manila device-tree patches/tools against TWRP 12.1 sources."""

from __future__ import annotations

import ast
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
DEVICE = ROOT / "device" / "motorola" / "manila"

# Support both the local recon layout (refs/twrp12) and a freshly synced AOSP
# workspace in GitHub Actions (bootable/recovery, system/vold, ...).
if (ROOT / "bootable" / "recovery").is_dir() and (ROOT / "system" / "vold").is_dir():
    TWRP_REC = ROOT / "bootable" / "recovery"
    TWRP_VOLD = ROOT / "system" / "vold"
    TWRP_REBOOT = ROOT / "system" / "core" / "reboot" / "reboot.c"
    SB = Path(tempfile.mkdtemp(prefix="manila_patch_sandbox_"))
else:
    TWRP = ROOT / "refs" / "twrp12"
    TWRP_REC = TWRP / "recovery_src" / "android_bootable_recovery-android-12.1"
    TWRP_VOLD = TWRP / "vold"
    TWRP_REBOOT = TWRP / "core" / "reboot.c"
    SB = TWRP / "sandbox"
PY = sys.executable

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

PATCH_TARGETS = {
    "default_timezone.patch": "data.cpp",
    "load_default_language_before_decrypt.patch": "twrp.cpp",
    "unisoc_fastboot_bootmode.patch": "startupArgs.cpp",
    "single_user_decryption_state.patch": "partitionmanager.cpp",
    "hide_unsupported_advanced_actions.patch": "gui/theme/common/portrait.xml",
    "preserve_boot_fastboot_bcb.patch": "install/get_args.cpp",
    "unisoc_mtp_ffs_v1.patch": "mtp/ffs/MtpDescriptors.cpp",
    "fix_twrp_apex_loop.patch": "twrpApex.cpp",
}


def parse_patch(patch_path: Path):
    """Parse a unified diff, returning hunks for its single target file."""
    lines = patch_path.read_text(encoding="utf-8").splitlines()
    hunks = []
    current = None
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("\\ No newline at end of file"):
            # Our patches all target newline-terminated files.
            raise ValueError(f"unexpected no-newline marker in {patch_path}")
        match = HUNK_RE.match(line)
        if match:
            if current is not None:
                hunks.append(current)
            current = {
                "old_start": int(match.group(1)),
                "old_count": int(match.group(2) or "1"),
                "new_start": int(match.group(3)),
                "new_count": int(match.group(4) or "1"),
                "old": [],
                "new": [],
            }
        elif current is not None and line[:1] in (" ", "+", "-"):
            content = line[1:] + "\n"
            if line.startswith(" "):
                current["old"].append(content)
                current["new"].append(content)
            elif line.startswith("-"):
                current["old"].append(content)
            else:
                current["new"].append(content)
        i += 1
    if current is not None:
        hunks.append(current)
    if not hunks:
        raise ValueError(f"no hunks found in {patch_path}")
    for hunk in hunks:
        if len(hunk["old"]) != hunk["old_count"]:
            raise ValueError(
                f"{patch_path}: old line count mismatch in "
                f"@@ -{hunk['old_start']},{hunk['old_count']} @@"
            )
        if len(hunk["new"]) != hunk["new_count"]:
            raise ValueError(
                f"{patch_path}: new line count mismatch in "
                f"@@ -{hunk['old_start']},{hunk['old_count']} @@"
            )
    return hunks


def apply_patch_strict(patch_path: Path, target_path: Path) -> tuple[bool, str]:
    """Apply a unified diff at its exact line numbers (no fuzz, no offset)."""
    hunks = parse_patch(patch_path)
    lines = target_path.read_text(encoding="utf-8").splitlines(keepends=True)
    delta = 0
    for hunk in hunks:
        if hunk["old_count"] == 0:
            index = hunk["old_start"] + delta
        else:
            index = hunk["old_start"] - 1 + delta
        old = hunk["old"]
        new = hunk["new"]
        actual = lines[index:index + len(old)]
        if actual != old:
            detail = f"hunk @@ -{hunk['old_start']},{hunk['old_count']} @@"
            for n, (got, want) in enumerate(zip(actual, old)):
                if got != want:
                    detail += (
                        f"; line {hunk['old_start'] + n}: expected "
                        f"{want!r}, got {got!r}"
                    )
                    break
            else:
                detail += f"; expected {len(old)} lines, found {len(actual)}"
            return False, detail
        lines[index:index + len(old)] = new
        delta += len(new) - len(old)
    target_path.write_bytes("".join(lines).encode("utf-8"))
    return True, f"{len(hunks)} hunk(s) applied at exact line numbers"


def make_sandbox() -> tuple[Path, Path, Path]:
    if SB.exists():
        shutil.rmtree(SB)
    rec = SB / "bootable" / "recovery"
    vold = SB / "system" / "vold"
    reboot = SB / "system" / "core" / "reboot"

    copies = [
        (TWRP_REC / "data.cpp", rec / "data.cpp"),
        (TWRP_REC / "twrp.cpp", rec / "twrp.cpp"),
        (TWRP_REC / "twrp-functions.cpp", rec / "twrp-functions.cpp"),
        (TWRP_REC / "partitionmanager.cpp", rec / "partitionmanager.cpp"),
        (TWRP_REC / "startupArgs.cpp", rec / "startupArgs.cpp"),
        (TWRP_REC / "install" / "get_args.cpp", rec / "install" / "get_args.cpp"),
        (TWRP_REC / "gui" / "theme" / "common" / "portrait.xml",
         rec / "gui" / "theme" / "common" / "portrait.xml"),
        (TWRP_REC / "mtp" / "ffs" / "MtpDescriptors.cpp",
         rec / "mtp" / "ffs" / "MtpDescriptors.cpp"),
        (TWRP_REC / "twrpApex.cpp", rec / "twrpApex.cpp"),
        (TWRP_REC / "minuitwrp" / "graphics_drm.cpp",
         rec / "minuitwrp" / "graphics_drm.cpp"),
        (TWRP_VOLD / "Keymaster.cpp", vold / "Keymaster.cpp"),
        (TWRP_VOLD / "Keymaster.h", vold / "Keymaster.h"),
        (TWRP_VOLD / "KeyStorage.cpp", vold / "KeyStorage.cpp"),
        (TWRP_VOLD / "MetadataCrypt.cpp", vold / "MetadataCrypt.cpp"),
        (TWRP_VOLD / "KeyUtil.cpp", vold / "KeyUtil.cpp"),
        (TWRP_VOLD / "FsCrypt.cpp", vold / "FsCrypt.cpp"),
        (TWRP_VOLD / "Decrypt.cpp", vold / "Decrypt.cpp"),
        (TWRP_REBOOT, reboot / "reboot.c"),
    ]
    for src, dst in copies:
        if not src.is_file():
            raise SystemExit(f"missing TWRP reference source: {src}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return rec, vold, reboot


def run_tool(name: str, args: list[Path]) -> bool:
    tool = DEVICE / "tools" / name
    result = subprocess.run(
        [PY, str(tool), *map(str, args)],
        capture_output=True,
        text=True,
    )
    status = "OK  " if result.returncode == 0 else "FAIL"
    output = (result.stdout + result.stderr).strip().replace("\n", " | ")
    print(f"{status} {name}: {output}")
    return result.returncode == 0


def test_python_syntax() -> bool:
    print("=== PYTHON SYNTAX ===")
    ok = True
    files = sorted(DEVICE.rglob("*.py"))
    for path in files:
        try:
            source = path.read_bytes().decode("utf-8")
            compile(source, str(path), "exec")
            tree = ast.parse(
                source, filename=str(path), feature_version=(3, 8)
            )
        except (SyntaxError, UnicodeDecodeError) as error:
            ok = False
            print(f"FAIL {path.relative_to(ROOT)}: {error}")
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and func.attr in ("read_text", "write_text")
                and any(kw.arg == "newline" for kw in node.keywords)
            ):
                ok = False
                print(
                    f"FAIL {path.relative_to(ROOT)}:{node.lineno}: "
                    f"{func.attr}(newline=...) is unavailable in the "
                    "older python3 used by the AOSP build"
                )
    print(f"{'OK  ' if ok else 'FAIL'} compiled {len(files)} Python files without bytecode output")
    return ok


def test_tree_hygiene() -> bool:
    print("\n=== DEVICE TREE HYGIENE ===")
    ok = True

    stale_markers = (
        "P720", "p720", "ZTE", "OrangeFox", "omni_", "fox_",
        "TAIST-8", "charge_pump", "ffs.gser",
    )
    text_exts = {
        ".mk", ".bp", ".fstab", ".patch", ".py", ".sh", ".rc", ".xml",
        ".md", ".yml", ".yaml", ".txt", ".json", ".conf",
    }
    skip_exts = {".img": None, ".lz4": None, ".bin": None, ".elf": None}
    for path in sorted(DEVICE.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(DEVICE)
        if rel.parts[0] == "prebuilt" or rel.parts[:2] == ("recovery", "root"):
            if path.suffix.lower() in skip_exts or path.name.startswith("fstab."):
                pass
        if path.suffix.lower() in (".img", ".lz4", ".bin", ".elf") or path.suffix == "":
            # Extensionless files in this tree are ELF binaries (init/recovery
            # are absent here) or first-stage fstab files handled below.
            if path.name.startswith("fstab."):
                data = path.read_bytes()
                if b"\r\n" in data:
                    ok = False
                    print(f"FAIL CRLF line ending: {rel}")
                continue
            if path.suffix == "" and path.name not in {
                "Android.mk", "Android.bp", "BoardConfig.mk", "device.mk",
                "twrp_manila.mk", "recovery.fstab", "prepare_sources.sh",
                "AndroidProducts.mk",
            }:
                continue
        if path.suffix.lower() in (".img", ".lz4", ".bin", ".elf"):
            continue
        if path.suffix.lower() not in text_exts and path.name not in {
            "Android.mk", "Android.bp", "BoardConfig.mk", "device.mk",
            "twrp_manila.mk", "recovery.fstab", "prepare_sources.sh",
            "AndroidProducts.mk",
        }:
            continue
        data = path.read_bytes()
        if b"\r\n" in data:
            ok = False
            print(f"FAIL CRLF line ending: {rel}")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            ok = False
            print(f"FAIL non-UTF-8 text file: {rel}")
            continue
        for line in text.splitlines():
            # The ramdisk preparation script intentionally lists forbidden
            # stock/ZTE markers in its negative validation tuples.
            if (
                rel.as_posix() == "tools/prepare_recovery_ramdisks.py"
                and line.strip().startswith('"')
                and line.strip().endswith('",')
            ):
                continue
            for marker in stale_markers:
                if marker in line:
                    ok = False
                    print(f"FAIL stale marker {marker!r} in {rel}: {line.strip()}")

    cache_artifacts = sorted(
        path.relative_to(DEVICE).as_posix()
        for path in DEVICE.rglob("*")
        if path.name == "__pycache__" or path.suffix in (".pyc", ".pyo")
    )
    if cache_artifacts:
        ok = False
        for relative in cache_artifacts:
            print(f"FAIL Python bytecode artifact in tree: {relative}")
    else:
        print("OK   no __pycache__/pyc artifacts in device tree")

    forbidden_paths = [
        DEVICE / "recovery" / "root" / "lib" / "modules",
        DEVICE / "recovery" / "root" / "first_stage_ramdisk" / "system" / "bin",
        DEVICE / "recovery" / "root" / "first_stage_ramdisk" / "system" / "lib64",
    ]
    for path in forbidden_paths:
        if path.exists() or path.is_symlink():
            ok = False
            print(f"FAIL forbidden path exists: {path.relative_to(ROOT)}")

    expected_hashes = {
        "prebuilt/dtb.img": (
            "9637e237fe56ca6c91527bdc416a9d26c2f513612a34ff18ec23586004ccf05f"
        ),
        "prebuilt/vendor_ramdisk_stock.lz4": (
            "d0a1f9c8672a5794a837018670e4ae6950ebb9ab3d60cb00f55fa93da6f28d1b"
        ),
        "patches/graphics_drm.cpp": (
            "8d5a7f23322031f106ae357c62d9f038b02b2f9f6107fa10e7c3c271aebf8260"
        ),
    }
    for relative, expected in expected_hashes.items():
        actual = hashlib.sha256((DEVICE / relative).read_bytes()).hexdigest()
        if actual != expected:
            ok = False
            print(f"FAIL sha256 {relative}: {actual} != {expected}")
        else:
            print(f"OK   sha256 {relative}")

    if not (DEVICE / "prepare_sources.sh").is_file():
        ok = False
        print("FAIL prepare_sources.sh is missing")
    else:
        print("OK   prepare_sources.sh present")
        prep_text = (DEVICE / "prepare_sources.sh").read_text(encoding="utf-8")
        for marker in (
            "--fuzz=0",
            "--batch --forward",
            "--batch --reverse --force",
            "install/get_args.cpp",
        ):
            if marker not in prep_text:
                ok = False
                print(f"FAIL prepare_sources.sh missing {marker!r}")
        if "recovery_main.cpp" in prep_text:
            ok = False
            print("FAIL prepare_sources.sh still targets unused recovery_main.cpp")

    products_text = (DEVICE / "AndroidProducts.mk").read_text(encoding="utf-8")
    if "twrp_manila-user \\" in products_text:
        ok = False
        print("FAIL AndroidProducts.mk still offers the unsupported user variant")

    android_mk = (DEVICE / "Android.mk").read_text(encoding="utf-8")
    for marker in (
        "LOCAL_MODULE := manila_boot_hal_recovery",
        "LOCAL_REQUIRED_MODULES := android.hardware.boot@1.2-impl",
        "LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)",
        "LOCAL_POST_INSTALL_CMD",
        "android.hardware.boot@1.0-impl-1.2.so",
        "include $(BUILD_PHONY_PACKAGE)",
    ):
        if marker not in android_mk:
            ok = False
            print(f"FAIL Android.mk missing boot HAL install marker {marker!r}")

    device_mk = (DEVICE / "device.mk").read_text(encoding="utf-8")
    for marker in (
        "PRODUCT_PACKAGES += android.hardware.boot@1.2-impl",
        "TARGET_RECOVERY_DEVICE_MODULES += manila_boot_hal_recovery",
    ):
        if marker not in device_mk:
            ok = False
            print(f"FAIL device.mk missing boot HAL build marker {marker!r}")

    board_config = (DEVICE / "BoardConfig.mk").read_text(encoding="utf-8")
    if "TW_HAS_SELINUX := true" not in board_config:
        ok = False
        print("FAIL BoardConfig.mk lost TW_HAS_SELINUX := true")
    if "TARGET_RECOVERY_SELINUX" in board_config:
        ok = False
        print("FAIL BoardConfig.mk sets TARGET_RECOVERY_SELINUX")
    if "prepare_recovery_ramdisks.py" not in board_config:
        ok = False
        print("FAIL BoardConfig.mk is missing prepare_recovery_ramdisks.py")

    print(f"{'OK  ' if ok else 'FAIL'} device tree hygiene")
    return ok


def test_gnu_patch_compatibility() -> bool:
    print("\n=== GNU PATCH COMPATIBILITY (forward/reverse probes) ===")
    patch_bin = shutil.which("patch")
    if not patch_bin:
        print("SKIP GNU patch not found on PATH")
        return True

    ok = True
    with tempfile.TemporaryDirectory(prefix="manila_gnu_patch_") as tmp:
        work = Path(tmp) / "tree"
        for name, rel in PATCH_TARGETS.items():
            target = work / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(TWRP_REC / rel, target)
            data = (DEVICE / "patches" / name).read_bytes()

            def run(*args: str) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [patch_bin, *args, "-d", str(work), "-p1"],
                    input=data,
                    capture_output=True,
                )

            forward = run("--batch", "--forward", "--silent", "--fuzz=0", "--dry-run")
            if forward.returncode != 0:
                ok = False
                print(f"FAIL {name}: GNU patch rejects clean forward application")
                print((forward.stdout + forward.stderr).decode("utf-8", "replace").strip())
                continue

            applied = run("--batch", "--forward", "--fuzz=0", "--no-backup-if-mismatch")
            reverse = run(
                "--batch", "--reverse", "--force", "--silent", "--fuzz=0", "--dry-run"
            )
            forward_again = run(
                "--batch", "--forward", "--silent", "--fuzz=0", "--dry-run"
            )
            if applied.returncode != 0:
                ok = False
                print(f"FAIL {name}: GNU patch failed to apply after the probe")
                print((applied.stdout + applied.stderr).decode("utf-8", "replace").strip())
            elif reverse.returncode != 0:
                ok = False
                print(f"FAIL {name}: reverse probe does not recognize the applied patch")
            elif forward_again.returncode == 0:
                ok = False
                print(f"FAIL {name}: forward probe succeeds again on patched source")
            else:
                print(f"OK   {name}: applies forward, reverse probe detects applied")

    print(f"{'OK  ' if ok else 'FAIL'} GNU patch compatibility")
    return ok


def test_patch_application(rec: Path, vold: Path, reboot: Path) -> bool:
    print("\n=== PATCH FILES (strict application, no fuzz/offset) ===")
    patch_targets = {
        name: rec / rel for name, rel in PATCH_TARGETS.items()
    }
    ok_all = True
    for name, target in patch_targets.items():
        ok, detail = apply_patch_strict(DEVICE / "patches" / name, target)
        print(f"{'OK  ' if ok else 'FAIL'} {name} -> {target.relative_to(SB)}: {detail}")
        ok_all = ok_all and ok
    return ok_all


def test_python_tools(rec: Path, vold: Path, reboot: Path) -> bool:
    print("\n=== PYTHON TOOLS (first pass + idempotent second pass) ===")
    invocations = [
        ("install_generic_drm_backend.py", [
            DEVICE / "patches" / "graphics_drm.cpp",
            rec / "minuitwrp" / "graphics_drm.cpp",
        ]),
        ("install_manila_reboot_bcb.py", [rec / "twrp-functions.cpp"]),
        ("install_manila_battery_status.py", [rec / "twrp.cpp"]),
        ("install_manila_keystore2_fix.py", [
            vold / "Keymaster.cpp", vold / "Keymaster.h",
            vold / "KeyStorage.cpp", vold / "MetadataCrypt.cpp",
            vold / "KeyUtil.cpp",
        ]),
        ("install_manila_metadata_fbe_remount.py", [rec / "partitionmanager.cpp"]),
        ("install_manila_gatekeeper_token_guard.py", [vold / "Decrypt.cpp"]),
        ("install_manila_fbe_compat.py", [
            vold / "FsCrypt.cpp", vold / "Decrypt.cpp",
        ]),
        ("install_manila_adb_reboot.py", [reboot / "reboot.c"]),
    ]

    ok = True
    for tool, args in invocations:
        ok = run_tool(tool, args) and ok
    print("--- second pass (must be no-op) ---")
    for tool, args in invocations:
        ok = run_tool(tool, args) and ok

    # Verify key markers survived and the DRM backend was installed.
    expected_markers = {
        rec / "data.cpp": ['TW_TIME_ZONE_VAR, "GRNLNDST3"'],
        rec / "twrp.cpp": ["kManilaOnlinePaths", "LoadLanguage"],
        rec / "twrp-functions.cpp": ["WriteManilaBootloaderMessage"],
        rec / "partitionmanager.cpp": ["Users_List.clear()", "Decrypt_FBE_DE"],
        rec / "startupArgs.cpp": ["boot-fastboot"],
        rec / "install" / "get_args.cpp": [
            'boot_command == "boot-recovery"',
            'boot_command == "boot-fastboot"',
        ],
        rec / "twrpApex.cpp": [
            "fstat(fd, &st)",
            "info.lo_sizelimit = apex_size;",
            "loadApexImage(fileToMount, num)",
            "makedev(7, num)",
            "ioctl(loop_fd, LOOP_CLR_FD, 0)",
            'bind_mount.c_str(), "erofs", MS_RDONLY, nullptr',
        ],
        rec / "minuitwrp" / "graphics_drm.cpp": ["drmModeSetCrtc"],
        vold / "Keymaster.cpp": ["operationFinished"],
        vold / "Keymaster.h": ["operationFinished"],
        vold / "KeyStorage.cpp": ["getUpgradedBlob()"],
        vold / "MetadataCrypt.cpp": ["recovery must not query BootControl"],
        vold / "KeyUtil.cpp": ["Created fscrypt session keyring"],
        vold / "Decrypt.cpp": ["gatekeeper_token_added", "update_plaintext"],
        vold / "FsCrypt.cpp": ["manila.crypto.fstab"],
        reboot / "reboot.c": ["Manila: an argument-less adb reboot"],
    }
    for path, markers in expected_markers.items():
        text = path.read_text(encoding="utf-8")
        for marker in markers:
            if marker not in text:
                ok = False
                print(f"FAIL marker {marker!r} missing from {path.relative_to(SB)}")
    forbidden_markers = {
        rec / "twrpApex.cpp": [
            "lseek(fd, 0, SEEK_END)",
            "loadApexImage(fileToMount, device_no)",
            "makedev(7, device_no)",
        ],
    }
    for path, markers in forbidden_markers.items():
        text = path.read_text(encoding="utf-8")
        for marker in markers:
            if marker in text:
                ok = False
                print(f"FAIL forbidden marker {marker!r} still in {path.relative_to(SB)}")
    print(f"{'OK  ' if ok else 'FAIL'} tools and resulting markers")
    return ok


def main() -> int:
    print("=== PYTHON SYNTAX ===")
    ok_syntax = test_python_syntax()
    ok_hygiene = test_tree_hygiene()
    ok_gnu_patch = test_gnu_patch_compatibility()

    rec, vold, reboot = make_sandbox()
    ok_patch = test_patch_application(rec, vold, reboot)
    ok_tools = test_python_tools(rec, vold, reboot) if ok_patch else False

    print("\n=== SUMMARY ===")
    print(f"syntax:    {'PASS' if ok_syntax else 'FAIL'}")
    print(f"hygiene:   {'PASS' if ok_hygiene else 'FAIL'}")
    print(f"gnu patch: {'PASS' if ok_gnu_patch else 'FAIL'}")
    print(f"patches:   {'PASS' if ok_patch else 'FAIL'}")
    print(f"tools:     {'PASS' if ok_tools else 'FAIL'}")
    return 0 if (
        ok_syntax and ok_hygiene and ok_gnu_patch and ok_patch and ok_tools
    ) else 1


if __name__ == "__main__":
    sys.exit(main())
