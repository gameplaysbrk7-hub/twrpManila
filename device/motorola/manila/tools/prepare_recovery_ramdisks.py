#!/usr/bin/env python3
"""Apply the manila boundary fixes to the TWRP and stock vendor ramdisks."""

from __future__ import annotations

import hashlib
import os
import shlex
import stat
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# These stock Android 13 service-context files name types that do not exist in
# the TWRP 12.1 recovery policy. They are outside first_stage_ramdisk and are
# not needed after force_normal_boot switches to the first-stage root.
STOCK_SERVICE_CONTEXTS = (
    "plat_service_contexts",
    "product_service_contexts",
    "system_ext_service_contexts",
    "vendor_service_contexts",
)

# Stock Android 13 AIDL boot HAL files must not be parsed by TWRP's Android
# 12.1 init or advertised to its VINTF service manager. TWRP ships its own
# HIDL boot control service for fastbootd. Each stock file is hash-pinned so
# the removal cannot silently miss a different firmware build.
STOCK_AIDL_BOOT_HAL_SHA256 = {
    "system/bin/hw/android.hardware.boot-service.default_recovery": (
        "675542951ed6ba9feda0b44f3b91927ad1623b5f255deb3c78f974b311bfd7c5"
    ),
    "system/bin/hw/vendor.sprd.hardware.boot-service.default_recovery": (
        "04eeef33b9448a7d90fb79249b79edb1aad249a172532324cc644d9bf8e92701"
    ),
    "system/etc/init/android.hardware.boot-service.default_recovery.rc": (
        "207c821e82c45a6b452b455034a4d9d1fb49d5947ef48d3bbc970f2cecad74f0"
    ),
    "system/etc/init/vendor.sprd.hardware.boot-service.default_recovery.rc": (
        "64496da5f318f599026082f6d00bda407aa168a280ffa47f8fd81d682bb8f94d"
    ),
    "system/etc/vintf/manifest/android.hardware.boot-service.default.xml": (
        "9301b27c2b44300a45c6993acac1b0663357ac493df6c71206e1a5249890cf85"
    ),
    "system/etc/vintf/manifest/vendor.sprd.hardware.boot-service.default.xml": (
        "ce8bff50e8bc75a03edf848af442144a5781d969e40647b5badf1e296139abfe"
    ),
}

STOCK_SERVICEMANAGER_RC = "system/etc/init/servicemanager.recovery.rc"
STOCK_SERVICEMANAGER_RC_SHA256 = (
    "e957d6102b03909de2f9b91073911cedb16f28ed9df546038453abbe8de7d08b"
)
TWRP_SERVICEMANAGER_RC = "system/etc/init/servicemanager.rc"

# Stock Android 13 ships a HIDL boot control implementation built against
# its newer libc++ (it references __libcpp_verbose_abort). TWRP's Android 12.1
# fastbootd service must load the android.hardware.boot@1.2-impl built by its
# own tree, installed by the manila_boot_hal_recovery phony module at this
# exact recovery-root path (which the HIDL passthrough loader searches).
BOOT_HAL_IMPL = "system/lib64/hw/android.hardware.boot@1.0-impl-1.2.so"
STOCK_BOOT_HAL_IMPL_SHA256 = (
    "0ab55530d0682aabf97404e01dfc176a9780bc53f92f15bbb682038e2549bb92"
)
BOOT_HAL_IMPL_SYMBOL = b"HIDL_FETCH_IBootControl"

STOCK_VENDOR_INIT_RC = "system/etc/init/hw/init.rc"
STOCK_VENDOR_INIT_RC_SHA256 = (
    "b53f3a43838dc1a5823559bc50d9c456f7cc3e5e2640e1c4a962e1b0c933f0b5"
)
TWRP_INIT_RC = "system/etc/init/hw/init.rc"

# Keep stock directories as mount points instead of replacing them with the
# generated recovery-root symlinks.
TWRP_MOUNT_POINT_LINKS = (
    "product",
    "system_ext",
)

FIRST_STAGE_FSTABS = (
    "first_stage_ramdisk/fstab.uis7870sc_2h10",
    "first_stage_ramdisk/fstab.uis7885_2h10",
    "first_stage_ramdisk/fstab.ums9620_1h10",
    "first_stage_ramdisk/fstab.ums9620_2h10",
    "first_stage_ramdisk/fstab.ums9620_2h10_uob",
    "first_stage_ramdisk/fstab.ums9620_2h10_uob_marlin3",
)

KEYMINT_LIBS = (
    "android.hardware.gatekeeper@1.0.so",
    "android.hardware.security.keymint-V1-ndk.so",
    "android.hardware.security.keymint-V2-ndk.so",
    "android.hardware.security.secureclock-V1-ndk.so",
    "android.hardware.security.sharedsecret-V1-ndk.so",
    "lib_android_keymaster_keymint_utils.so",
    "libkeymaster_messages.so",
    "libkeymaster_portable.so",
    "libkeymint.so",
    "libpuresoftkeymasterdevice.so",
    "libtrusty.so",
    "libtrustyHalHelper.so",
)

# Stock vendor-ramdisk libraries copied into the isolated manila-keymint
# directory. The stock Unisoc binaries need the stock ABI versions ahead of
# TWRP's Android 12.1 libbase/libc++ in /system/lib64.
STOCK_KEYMINT_LIB_DIR = "system/lib64/manila-keymint"
STOCK_KEYMINT_LIBS = (
    "libbase.so",
    "libc++.so",
)

EXECUTABLES_0755 = (
    "system/bin/sprdstorageproxyd",
    "system/bin/tee_rpc",
    "system/bin/tsupplicant",
    "system/bin/hw/android.hardware.gatekeeper@1.0-service.trusty",
    "system/bin/hw/android.hardware.security.keymint@2.0-unisoc.service.trusty",
)

# mkbootfs applies the compiled-in libcutils fs_config rule
# { 00750, AID_ROOT, AID_SHELL, 0, "init*" } to every top-level init file, so
# these recovery rc files are packaged as 0750 regardless of their source mode.
INIT_FILES_0750 = (
    "init.recovery.common.rc",
    "init.recovery.ums9620.rc",
    "init.recovery.ums9620_2h10.rc",
    "init.recovery.usb.rc",
)

REGULAR_FILES_0644 = (
    "ueventd.ums9620_2h10.rc",
    "system/etc/ueventd.rc",
    "system/etc/manila.crypto.fstab",
    "system/etc/init/servicemanager.rc",
    "system/etc/init/snapuserd.rc",
    "vendor/etc/vintf/manifest.xml",
    "vendor/odm/firmware/gatekeeper.elf",
    "system/vendor/gatekeeper.elf",
    "system/etc/firmware/chipone_firmware.bin",
    "system/etc/firmware/chipone_limit.bin",
    "lib/firmware/chipone_firmware.bin",
    "lib/firmware/chipone_limit.bin",
    BOOT_HAL_IMPL,
    *FIRST_STAGE_FSTABS,
    *tuple(f"system/lib64/manila-keymint/{name}" for name in KEYMINT_LIBS),
    *tuple(f"{STOCK_KEYMINT_LIB_DIR}/{name}" for name in STOCK_KEYMINT_LIBS),
)

DEVICE_DIRS_0755 = (
    "system/lib64/manila-keymint",
    "system/lib64/hw",
    "system/etc/firmware",
    "system/vendor",
    "vendor",
    "vendor/etc",
    "vendor/etc/vintf",
    "vendor/odm",
    "vendor/odm/firmware",
    "lib/firmware",
    "first_stage_ramdisk",
)

REQUIRED_TWRP_FILES = (
    "sepolicy",
    "prop.default",
    "plat_file_contexts",
    "vendor_file_contexts",
    "system/bin/init",
    "system/bin/recovery",
    "system/etc/init/hw/init.rc",
    "system/etc/recovery.fstab",
    "init.recovery.common.rc",
    "init.recovery.ums9620.rc",
    "init.recovery.ums9620_2h10.rc",
    "init.recovery.usb.rc",
    "ueventd.ums9620_2h10.rc",
    "system/etc/ueventd.rc",
    "system/etc/manila.crypto.fstab",
    "system/etc/init/servicemanager.rc",
    "system/etc/init/snapuserd.rc",
    "vendor/etc/vintf/manifest.xml",
    "system/bin/hw/android.hardware.gatekeeper@1.0-service.trusty",
    "system/bin/hw/android.hardware.security.keymint@2.0-unisoc.service.trusty",
    "system/bin/sprdstorageproxyd",
    "system/bin/tee_rpc",
    "system/bin/tsupplicant",
    "system/vendor/gatekeeper.elf",
    "vendor/odm/firmware/gatekeeper.elf",
    "system/etc/firmware/chipone_firmware.bin",
    "system/etc/firmware/chipone_limit.bin",
    "lib/firmware/chipone_firmware.bin",
    "lib/firmware/chipone_limit.bin",
    BOOT_HAL_IMPL,
    *FIRST_STAGE_FSTABS,
    *tuple(f"system/lib64/manila-keymint/{name}" for name in KEYMINT_LIBS),
)

CHIPONE_MODULE = "chipone_tddi_spi_ts.ko"

BUILD_SECURITY_PATCH = "2026-11-01"
VENDOR_SECURITY_PATCH = "2026-04-05"
ANDROID_RELEASE = "15"
ANDROID_SDK = "35"

# SHA-256 of the stock manila payloads copied into recovery/root. Keeping the
# exact stock bytes avoids mixing in binaries from a different firmware build.
EXPECTED_PAYLOAD_SHA256 = {
    "system/etc/init/snapuserd.rc": (
        "3a6966f87823b2726a231e7244adf78ad91d581bf4e8b1580630ebb82cc6c498"
    ),
    "system/bin/hw/android.hardware.gatekeeper@1.0-service.trusty": (
        "05e3deffac91734a9762c719c21285f79650c94e8041f5e600cb003b1f10dbc4"
    ),
    "system/bin/hw/android.hardware.security.keymint@2.0-unisoc.service.trusty": (
        "8c676c154021c7587d231e5450b5630fb54744aa724b27ac50a800243a79f249"
    ),
    "system/bin/sprdstorageproxyd": (
        "1dc7403462f9ba422b21440cbe4ad825774a76e67b3727ec1d80a7cc3388b473"
    ),
    "system/bin/tee_rpc": (
        "79f957b317f841491ad49d5a5b9c3dbc93c29c84c65746c9a76e226e669a447b"
    ),
    "system/bin/tsupplicant": (
        "2b9fd66cf8d3e45ac51690ac0d80042c3d79408c9b07e36fd721b063e1c7e343"
    ),
    "system/etc/firmware/chipone_firmware.bin": (
        "a06c490610c3fc213fe0fdcf200270a879bef71f2436f5b4f86097d0a765ccf5"
    ),
    "lib/firmware/chipone_firmware.bin": (
        "a06c490610c3fc213fe0fdcf200270a879bef71f2436f5b4f86097d0a765ccf5"
    ),
    "system/etc/firmware/chipone_limit.bin": (
        "068406507a1264ecfdff93749fbbdb6a4f54e49d2cff9275782f1c3393e43746"
    ),
    "lib/firmware/chipone_limit.bin": (
        "068406507a1264ecfdff93749fbbdb6a4f54e49d2cff9275782f1c3393e43746"
    ),
    "system/vendor/gatekeeper.elf": (
        "d511c4c4a11e52c53cbade89bc4903fd4625ada2bfa5304d9e65f43533844737"
    ),
    "vendor/odm/firmware/gatekeeper.elf": (
        "d511c4c4a11e52c53cbade89bc4903fd4625ada2bfa5304d9e65f43533844737"
    ),
    "system/lib64/manila-keymint/android.hardware.gatekeeper@1.0.so": (
        "b92ec78202928e34b82a18bcd03a5674e2b5ce820ccd5396088c3d5ed82c3959"
    ),
    "system/lib64/manila-keymint/android.hardware.security.keymint-V1-ndk.so": (
        "9b9744061c81b5158eece398a54bb863d9efdfb2e106243a23770b91729a46a5"
    ),
    "system/lib64/manila-keymint/android.hardware.security.keymint-V2-ndk.so": (
        "9bc7a095de13b799693c59d3caeeb2bcdf570aa1211df589f0135607f79331d9"
    ),
    "system/lib64/manila-keymint/android.hardware.security.secureclock-V1-ndk.so": (
        "53a8f4749bcf5f034b02e3690591e0918e4340ad214507051e92fa80be6f35ac"
    ),
    "system/lib64/manila-keymint/android.hardware.security.sharedsecret-V1-ndk.so": (
        "8fa34945abb1cbe81f3bdef6a3b75e548311f82eab4dedc61d282b8c49156834"
    ),
    "system/lib64/manila-keymint/lib_android_keymaster_keymint_utils.so": (
        "ad743c146d34206b2312abb1c819a6760d173fad35f65061f4b163b50ece1ae0"
    ),
    "system/lib64/manila-keymint/libkeymaster_messages.so": (
        "136cca8ed00b3416637a9897ef0d3c6ebdf3b76b72d0a0cf9b43fd400469f59a"
    ),
    "system/lib64/manila-keymint/libkeymaster_portable.so": (
        "330f8de97feedc83b83b2ea321012ccdd8051979bf79e5823ac4bb8ba1f5286b"
    ),
    "system/lib64/manila-keymint/libkeymint.so": (
        "da1b9b453c1ce4750a00a1837945e247920178a842830fc4497493b84e1d0216"
    ),
    "system/lib64/manila-keymint/libpuresoftkeymasterdevice.so": (
        "1c495c8c41681d1f14b1c7c41c1cc183249885b8a4c98ef3239fcdfcefbdcc5b"
    ),
    "system/lib64/manila-keymint/libtrusty.so": (
        "aaf45572b0c73182c208e09e2609732fdd6e632f3fdb49ca89f1eb73ca21f42d"
    ),
    "system/lib64/manila-keymint/libtrustyHalHelper.so": (
        "69fc476a99aa0f21114ea1dddf16926d6c4b72ec277dbd410001694256dcfde3"
    ),
    "system/lib64/manila-keymint/libbase.so": (
        "404b929eb577c19d8b072be4fa1073ad99d7fd2fbf43ea6ef977e694b8c0c584"
    ),
    "system/lib64/manila-keymint/libc++.so": (
        "794eb8fafd7be35da3725e9ec0b15189c6f4f2544f5b78afd8a647dde5b69195"
    ),
}


def fail(message: str) -> None:
    raise SystemExit(message)


def require_file(path: Path, minimum_size: int = 1) -> None:
    if not path.is_file():
        fail(f"required file is missing: {path}")
    if path.stat().st_size < minimum_size:
        fail(f"required file is empty or too small: {path}")


def write_text_lf(path: Path, text: str) -> None:
    # AOSP's build PATH may provide an older python3 whose Path.write_text()
    # does not accept newline=. Writing UTF-8 bytes keeps LF endings portably.
    path.write_bytes(text.encode("utf-8"))


def set_property(path: Path, name: str, value: str) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    prefix = name + "="
    matches = [index for index, line in enumerate(lines) if line.startswith(prefix)]
    if len(matches) != 1:
        fail(
            f"expected exactly one {name} entry in {path}, found {len(matches)}"
        )
    lines[matches[0]] = prefix + value
    write_text_lf(path, "\n".join(lines) + "\n")


def validate_manifest(path: Path) -> None:
    try:
        tree = ET.parse(path)
    except ET.ParseError as error:
        fail(f"invalid VINTF manifest {path}: {error}")
    if tree.getroot().tag != "manifest":
        fail(f"unexpected VINTF manifest root in {path}")
    text = path.read_text(encoding="utf-8")
    required_markers = (
        "android.hardware.security.keymint",
        "IKeyMintDevice/default",
        "android.hardware.gatekeeper",
        "@1.0::IGatekeeper/default",
    )
    for marker in required_markers:
        if marker not in text:
            fail(f"VINTF manifest {path} is missing {marker!r}")


def validate_crypto_fstab(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    if "atgc" in text:
        fail(f"unsupported atgc flag remains in {path}")
    if "avb=" in text or "avb_keys" in text:
        fail(f"AVB flag remains in crypto fstab {path}")

    metadata_lines = [
        line
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
        and " /metadata " in line
    ]
    data_lines = [
        line
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
        and " /data " in line
    ]
    if len(metadata_lines) != 1 or len(data_lines) != 1:
        fail(f"unexpected /metadata or /data entries in {path}")
    if "f2fs" not in metadata_lines[0] or "/dev/block/by-name/metadata" not in metadata_lines[0]:
        fail(f"unexpected /metadata entry in {path}")

    data_line = data_lines[0]
    for marker in (
        "/dev/block/by-name/userdata",
        "f2fs",
        "inlinecrypt",
        "fsync_mode=nobarrier",
        "latemount",
        "wait",
        "quota",
        "check",
        "fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized",
        "keydirectory=/metadata/vold/metadata_encryption",
        "reservedsize=128M",
        "checkpoint=fs",
        "formattable",
    ):
        if marker not in data_line:
            fail(f"crypto fstab {path} /data entry is missing {marker!r}")


INIT_SERVICE_OPTIONS = frozenset({
    "capabilities",
    "class",
    "console",
    "critical",
    "disabled",
    "enter_namespace",
    "file",
    "group",
    "interface",
    "keycodes",
    "memcg.limit_in_bytes",
    "memcg.limit_percent",
    "memcg.limit_property",
    "memcg.swappiness",
    "namespace",
    "oneshot",
    "onrestart",
    "oom_score_adjust",
    "override",
    "priority",
    "reboot_on_failure",
    "seclabel",
    "setenv",
    "shutdown",
    "sigstop",
    "socket",
    "stdio_to_kmsg",
    "task_profiles",
    "timeout_period",
    "updatable",
    "user",
    "writepid",
})

INIT_SERVICE_OPTIONS_MIN_ARGS = {
    "capabilities": 1,
    "class": 1,
    "enter_namespace": 2,
    "file": 5,
    "group": 1,
    "interface": 2,
    "keycodes": 1,
    "onrestart": 1,
    "priority": 1,
    "reboot_on_failure": 2,
    "seclabel": 1,
    "setenv": 2,
    "shutdown": 1,
    "socket": 3,
    "task_profiles": 1,
    "timeout_period": 1,
    "user": 1,
    "writepid": 1,
}

INIT_ACTION_MIN_ARGS = {
    "chmod": 2,
    "chown": 2,
    "class_reset": 1,
    "class_start": 1,
    "class_stop": 1,
    "copy": 2,
    "enable": 1,
    "export": 2,
    "insmod": 1,
    "loglevel": 1,
    "mkdir": 1,
    "mount": 3,
    "mount_all": 1,
    "restorecon": 1,
    "restorecon_recursive": 1,
    "rm": 1,
    "rmdir": 1,
    "rmmod": 1,
    "setprop": 2,
    "start": 1,
    "stop": 1,
    "symlink": 2,
    "trigger": 1,
    "wait": 1,
    "wait_for_property": 1,
    "write": 2,
}


def check_init_grammar(text: str, label: str) -> dict:
    """Validate the sections and commands used by manila's init rc files.

    Returns the parsed services, actions, imports and early-init section count.
    Raises ValueError for malformed sections, empty bodies, or init options
    placed in the wrong section kind (for example service options inside an
    'on' action block).
    """
    services: dict[str, dict] = {}
    actions: list[dict] = []
    imports: list[str] = []
    current_kind = None
    current_name = None
    current_trigger = None
    current_lines = 0
    early_init_sections = 0

    def finish_section() -> None:
        nonlocal current_kind, current_name, current_trigger, current_lines
        if current_kind is not None and current_lines == 0:
            where = current_name if current_kind == "service" else current_trigger
            raise ValueError(f"{label}: empty {current_kind} section {where!r}")
        current_kind = None
        current_name = None
        current_trigger = None
        current_lines = 0

    logical_lines: list[tuple[int, str]] = []
    pending = ""
    for number, raw in enumerate(text.splitlines(), 1):
        stripped_right = raw.rstrip()
        if stripped_right.endswith("\\"):
            pending += stripped_right[:-1] + " "
            continue
        logical_lines.append((number, pending + raw))
        pending = ""
    if pending:
        raise ValueError(f"{label}: unterminated line continuation")

    for number, raw in logical_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            tokens = shlex.split(stripped, comments=False, posix=True)
        except ValueError as error:
            raise ValueError(
                f"{label}:{number}: cannot tokenize line: {error}"
            ) from error
        if not tokens:
            continue
        if raw[0] not in " \t":
            finish_section()
            keyword = tokens[0]
            if keyword == "import":
                if len(tokens) != 2:
                    raise ValueError(
                        f"{label}:{number}: malformed import statement: "
                        f"{stripped!r}"
                    )
                imports.append(tokens[1])
            elif keyword == "service":
                if len(tokens) < 3:
                    raise ValueError(
                        f"{label}:{number}: service needs a name and a "
                        f"program path: {stripped!r}"
                    )
                name = tokens[1]
                if name in services:
                    raise ValueError(
                        f"{label}:{number}: duplicate service {name!r}"
                    )
                services[name] = {"line": number, "options": []}
                current_kind = "service"
                current_name = name
            elif keyword == "on":
                if len(tokens) < 2:
                    raise ValueError(
                        f"{label}:{number}: action is missing its trigger: "
                        f"{stripped!r}"
                    )
                trigger = " ".join(tokens[1:])
                if trigger == "early-init":
                    early_init_sections += 1
                actions.append(
                    {"line": number, "trigger": trigger, "commands": []}
                )
                current_kind = "on"
                current_trigger = trigger
            else:
                raise ValueError(
                    f"{label}:{number}: unexpected top-level statement: "
                    f"{stripped!r}"
                )
            continue

        if current_kind is None:
            raise ValueError(
                f"{label}:{number}: indented line outside a section: "
                f"{stripped!r}"
            )
        if current_kind == "on":
            command = tokens[0]
            if command in INIT_SERVICE_OPTIONS:
                raise ValueError(
                    f"{label}:{number}: service option {command!r} is not "
                    f"valid inside action 'on {current_trigger}'"
                )
            minimum = INIT_ACTION_MIN_ARGS.get(command)
            if minimum is not None and len(tokens) - 1 < minimum:
                raise ValueError(
                    f"{label}:{number}: command {command!r} needs at least "
                    f"{minimum} argument(s): {stripped!r}"
                )
            actions[-1]["commands"].append(tokens)
            current_lines += 1
        else:
            option = tokens[0]
            if option not in INIT_SERVICE_OPTIONS:
                raise ValueError(
                    f"{label}:{number}: invalid option {option!r} in service "
                    f"{current_name!r}"
                )
            minimum = INIT_SERVICE_OPTIONS_MIN_ARGS.get(option)
            if minimum is not None and len(tokens) - 1 < minimum:
                raise ValueError(
                    f"{label}:{number}: option {option!r} needs at least "
                    f"{minimum} argument(s): {stripped!r}"
                )
            services[current_name]["options"].append(tokens)
            current_lines += 1

    finish_section()
    return {
        "services": services,
        "actions": actions,
        "imports": imports,
        "early_init_sections": early_init_sections,
    }


def validate_init_syntax(text: str, path: Path) -> dict:
    try:
        return check_init_grammar(text, str(path))
    except ValueError as error:
        fail(str(error))


def validate_twrp_fstab(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for required_mount in ("/data ", "/metadata ", "/vendor_boot "):
        if required_mount not in text:
            fail(f"recovery.fstab {path} is missing {required_mount.strip()}")
    for stale in (
        "mmcblk0boot",
        "spl_bk",
        "l_ldsp",
        "l_gdsp",
        "l_modem",
        "wcnmodem",
        "gnssmodem",
    ):
        if stale in text:
            fail(f"recovery.fstab {path} still references {stale!r}")


def remove_stock_aidl_boot_hal(vendor_root: Path) -> None:
    for relative, expected_hash in STOCK_AIDL_BOOT_HAL_SHA256.items():
        path = vendor_root / relative
        require_file(path)
        actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            fail(
                f"unexpected stock AIDL boot HAL payload SHA-256 for "
                f"{relative}: got {actual_hash}, expected {expected_hash}"
            )

    for relative in STOCK_AIDL_BOOT_HAL_SHA256:
        path = vendor_root / relative
        path.unlink()
        if path.exists() or path.is_symlink():
            fail(f"failed to remove stock AIDL boot HAL file: {path}")

    print(
        "Removed stock Android 13 AIDL boot HAL rc files, VINTF fragments, "
        "and binaries from the vendor ramdisk"
    )


def remove_stock_legacy_boot_hal_impl(vendor_root: Path) -> None:
    path = vendor_root / BOOT_HAL_IMPL
    require_file(path, minimum_size=4096)
    actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual_hash != STOCK_BOOT_HAL_IMPL_SHA256:
        fail(
            f"unexpected stock Android 13 boot HAL impl SHA-256 for "
            f"{BOOT_HAL_IMPL}: got {actual_hash}, "
            f"expected {STOCK_BOOT_HAL_IMPL_SHA256}"
        )
    path.unlink()
    if path.exists() or path.is_symlink():
        fail(f"failed to remove stock Android 13 boot HAL impl: {path}")
    print(
        f"Removed stock Android 13 HIDL boot HAL impl {BOOT_HAL_IMPL} from "
        "the vendor ramdisk"
    )


def remove_stock_duplicate_servicemanager(vendor_root: Path) -> None:
    path = vendor_root / STOCK_SERVICEMANAGER_RC
    require_file(path)
    actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual_hash != STOCK_SERVICEMANAGER_RC_SHA256:
        fail(
            f"unexpected stock servicemanager.recovery.rc SHA-256: "
            f"got {actual_hash}, expected {STOCK_SERVICEMANAGER_RC_SHA256}"
        )
    path.unlink()
    if path.exists() or path.is_symlink():
        fail(f"failed to remove duplicate stock rc file: {path}")

    print(
        "Removed stock system/etc/init/servicemanager.recovery.rc so "
        "TWRP's servicemanager.rc is the only servicemanager definition"
    )


def validate_init_rc(vendor_root: Path, recovery_root: Path) -> None:
    stock_path = vendor_root / STOCK_VENDOR_INIT_RC
    require_file(stock_path, minimum_size=4096)
    stock_hash = hashlib.sha256(stock_path.read_bytes()).hexdigest()
    if stock_hash != STOCK_VENDOR_INIT_RC_SHA256:
        fail(
            f"stock vendor init.rc SHA-256 mismatch: got {stock_hash}, "
            f"expected {STOCK_VENDOR_INIT_RC_SHA256}"
        )
    stock_text = stock_path.read_text(encoding="utf-8")
    for marker in (
        "import /init.recovery.common.rc",
        "start servicemanager",
        "class_start hal",
        "service charger /system/bin/charger",
    ):
        if marker not in stock_text:
            fail(f"stock vendor init.rc is missing {marker!r}: {stock_path}")
    if "import /init.recovery.service.rc" in stock_text:
        fail(f"stock vendor init.rc unexpectedly contains TWRP imports: {stock_path}")

    twrp_path = recovery_root / TWRP_INIT_RC
    require_file(twrp_path, minimum_size=4096)
    twrp_text = twrp_path.read_text(encoding="utf-8")
    for marker in (
        "import /init.recovery.logd.rc",
        "import /init.recovery.ldconfig.rc",
        "import /init.recovery.mksh.rc",
        "import /init.recovery.usb.rc",
        "import /init.recovery.service.rc",
        "import /init.recovery.${ro.hardware}.rc",
        "class_start default",
        "service adbd /system/bin/adbd --root_seclabel=u:r:su:s0 "
        "--device_banner=recovery",
    ):
        if marker not in twrp_text:
            fail(f"TWRP recovery init.rc is missing {marker!r}: {twrp_path}")
    for forbidden in (
        "import /init.recovery.common.rc",
        "start servicemanager",
        "class_start hal",
        "service charger /system/bin/charger",
    ):
        if forbidden in twrp_text:
            fail(f"TWRP recovery init.rc still contains {forbidden!r}: {twrp_path}")


def validate_recovery_service_rc(recovery_root: Path) -> None:
    servicemanager_path = recovery_root / TWRP_SERVICEMANAGER_RC
    require_file(servicemanager_path)
    servicemanager = servicemanager_path.read_text(encoding="utf-8")
    for marker in (
        "on init",
        "start servicemanager",
        "service servicemanager /system/bin/servicemanager",
        "disabled",
        "seclabel u:r:recovery:s0",
    ):
        if marker not in servicemanager:
            fail(f"TWRP servicemanager.rc is missing {marker!r}")
    if (
        (recovery_root / STOCK_SERVICEMANAGER_RC).exists()
        or (recovery_root / STOCK_SERVICEMANAGER_RC).is_symlink()
    ):
        fail(
            "duplicate stock servicemanager.recovery.rc must not be present "
            "in the recovery root"
        )

    snapuserd = (recovery_root / "system/etc/init/snapuserd.rc").read_text(
        encoding="utf-8"
    )
    for marker in (
        "service snapuserd /system/bin/snapuserd",
        "service snapuserd_proxy /system/bin/snapuserd -socket-handoff",
        "task_profiles OtaProfiles",
        "seclabel u:r:snapuserd:s0",
        "on property:init.svc.snapuserd=stopped",
    ):
        if marker not in snapuserd:
            fail(f"snapuserd.rc is missing {marker!r}")


def validate_usb_stub(recovery_root: Path) -> None:
    path = recovery_root / "init.recovery.usb.rc"
    text = path.read_text(encoding="utf-8")
    for marker in (
        "import /init.recovery.usb.rc",
        "TW_EXCLUDE_DEFAULT_USB_INIT=true",
        "configfs USB gadget setup lives in init.recovery.common.rc",
    ):
        if marker not in text:
            fail(f"init.recovery.usb.rc is missing {marker!r}")
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            fail(
                f"init.recovery.usb.rc must be comment-only, found active "
                f"line {number}: {line!r}"
            )


def validate_common_rc(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    parsed = validate_init_syntax(text, path)
    if parsed["early_init_sections"] != 1:
        fail(
            f"init.recovery.common.rc {path} must contain exactly one "
            f"'on early-init' section, found {parsed['early_init_sections']}"
        )
    if not parsed["actions"]:
        fail(f"init.recovery.common.rc {path} must contain action sections")

    required_markers = (
        "on property:ro.bootmode=recovery",
        "class_start recovery",
        "on property:sys.usb.config=none && property:sys.usb.configfs=1",
        "# TWRP's init.rc removes f1",
        "ffs.mtp",
        "mtp,adb",
        "mtp_adb",
        "0x18d1",
        "0x4ee2",
        "no_disconnect=1",
        "mkdir /config/usb_gadget/g1/functions/sprdgser.gs0",
        "mkdir /config/usb_gadget/g1/functions/mtp.gs0",
    )
    for marker in required_markers:
        if marker not in text:
            fail(f"init.recovery.common.rc {path} is missing {marker!r}")
    for forbidden in (
        "TAIST-8",
        "charge_pump",
        "ffs.gser",
        "clear_bcb",
        "ro.twrp.fastbootd",
        "service healthd",
        "start healthd",
        "create_splloader_dual_slot_byname_path",
        "create_spl_link_recovery",
    ):
        if forbidden in text:
            fail(f"init.recovery.common.rc {path} contains {forbidden!r}")

    # TWRP itself clears the BCB in TWFunc::Clear_Bootloader_Message() and
    # writes reboot targets directly in TWFunc::tw_reboot(); no init service
    # should race startupArgs for the misc partition.
    if "start clear_bcb" in text:
        fail(
            f"init.recovery.common.rc {path} still starts the removed "
            "clear_bcb service"
        )


def validate_wrapper_rc(recovery_root: Path) -> None:
    path = recovery_root / "init.recovery.ums9620_2h10.rc"
    text = path.read_text(encoding="utf-8")
    parsed = validate_init_syntax(text, path)
    if parsed["early_init_sections"] != 1:
        fail(
            f"wrapper rc {path} must contain exactly one 'on early-init' "
            f"section, found {parsed['early_init_sections']}"
        )
    if not parsed["services"] or not parsed["actions"]:
        fail(f"wrapper rc {path} must declare services and action sections")
    for action in parsed["actions"]:
        for command in action["commands"]:
            if command[0] == "start" and command[1] not in parsed["services"]:
                fail(
                    f"wrapper rc {path} starts undeclared service "
                    f"{command[1]!r} in 'on {action['trigger']}'"
                )

    required_markers = (
        "import /init.recovery.common.rc",
        "setprop keymaster_ver 4.x",
        "service manila-keymint",
        "service manila-rpmbproxy",
        "service manila-nsproxy",
        "service manila-tee-rpc",
        "service manila-tsupplicant /system/bin/tsupplicant "
        "odm/firmware odm/firmware/fingerprint vendor/firmware",
        "service manila-gatekeeper",
        "start manila-keymint",
        "start manila-rpmbproxy",
        "start manila-nsproxy",
        "start manila-tee-rpc",
        "start manila-tsupplicant",
        "start manila-gatekeeper",
        "chmod 0660 /dev/rpmb0",
        "chmod 0660 /dev/trusty-ipc-dev0",
        "/system/lib64/manila-keymint:/system/lib64",
        "seclabel u:r:recovery:s0",
    )
    for marker in required_markers:
        if marker not in text:
            fail(f"wrapper rc {path} is missing {marker!r}")
    for forbidden in (
        "p720",
        "P720",
        "mmcblk0rpmb",
        "symlink /dev/rpmb0",
    ):
        if forbidden in text:
            fail(f"wrapper rc {path} contains forbidden {forbidden!r}")

    rpmb_lines = [
        line
        for line in text.splitlines()
        if line.lstrip().startswith("service manila-rpmbproxy")
    ]
    if len(rpmb_lines) != 1:
        fail(f"expected one manila-rpmbproxy service in {path}")
    if " -r " in rpmb_lines[0] or rpmb_lines[0].rstrip().endswith(" -r"):
        fail(f"manila-rpmbproxy must not override the stock rpmb device in {path}")
    if " -p /data/vendor/sprd_ss" not in rpmb_lines[0]:
        fail(f"manila-rpmbproxy lost its storage path in {path}")

    fallback = recovery_root / "init.recovery.ums9620.rc"
    fallback_text = fallback.read_text(encoding="utf-8")
    if "import /init.recovery.common.rc" not in fallback_text:
        fail(f"fallback wrapper does not import the common rc: {fallback}")
    fallback_parsed = validate_init_syntax(fallback_text, fallback)
    if (
        fallback_parsed["services"]
        or fallback_parsed["actions"]
        or fallback_parsed["imports"] != ["/init.recovery.common.rc"]
        or fallback_parsed["early_init_sections"] != 0
    ):
        fail(
            f"fallback wrapper must only import /init.recovery.common.rc: "
            f"{fallback}"
        )


def validate_ueventd(recovery_root: Path) -> None:
    system_rc = (recovery_root / "system/etc/ueventd.rc").read_text(
        encoding="utf-8"
    )
    for marker in (
        "firmware_directories /etc/firmware/ /odm/firmware/ /vendor/firmware/",
        "/dev/block/by-name/miscdata",
        "/dev/block/by-name/persist",
        "/dev/block/by-name/sysdumpdb",
        "/dev/block/by-name/l_agdsp_*",
        "/dev/st21nfc",
        "/dev/trusty-ipc-dev0",
        "/dev/rpmb0",
    ):
        if marker not in system_rc:
            fail(f"system/etc/ueventd.rc is missing {marker!r}")

    hardware_rc = (recovery_root / "ueventd.ums9620_2h10.rc").read_text(
        encoding="utf-8"
    )
    for marker in (
        "/dev/block/by-name/miscdata",
        "/dev/block/by-name/persist",
        "/dev/block/by-name/sysdumpdb",
        "/dev/block/by-name/l_agdsp_*",
        "/dev/st21nfc",
        "/dev/trusty-ipc-dev0",
        "/dev/rpmb0",
    ):
        if marker not in hardware_rc:
            fail(f"ueventd.ums9620_2h10.rc is missing {marker!r}")


def validate_first_stage_fstabs(root: Path, label: str) -> None:
    for relative in FIRST_STAGE_FSTABS:
        path = root / relative
        require_file(path)
        text = path.read_text(encoding="utf-8")
        if "avb=" in text or "avb_keys" in text:
            fail(f"AVB flags remain in {label} first-stage fstab: {path}")
        if "first_stage_mount" not in text:
            fail(f"first-stage fstab lost first_stage_mount: {path}")


def validate_boot_hal_impl(recovery_root: Path) -> None:
    path = recovery_root / BOOT_HAL_IMPL
    require_file(path, minimum_size=4096)
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        fail(
            f"TWRP-built boot control HAL impl is not an ELF file: {path} "
            f"(header {data[:4]!r})"
        )
    actual_hash = hashlib.sha256(data).hexdigest()
    if actual_hash == STOCK_BOOT_HAL_IMPL_SHA256:
        fail(
            f"recovery boot control HAL impl is still the incompatible stock "
            f"Android 13 build: {path}"
        )
    if BOOT_HAL_IMPL_SYMBOL not in data:
        fail(
            f"TWRP-built boot control HAL impl does not contain "
            f"{BOOT_HAL_IMPL_SYMBOL!r}: {path}"
        )
    print(
        f"Validated TWRP-built android.hardware.boot@1.2-impl at "
        f"{BOOT_HAL_IMPL}"
    )


def validate_binaries(recovery_root: Path) -> None:
    required_elfs = (
        "system/bin/init",
        "system/bin/recovery",
        "system/bin/sprdstorageproxyd",
        "system/bin/tee_rpc",
        "system/bin/tsupplicant",
        "system/bin/hw/android.hardware.gatekeeper@1.0-service.trusty",
        "system/bin/hw/android.hardware.security.keymint@2.0-unisoc.service.trusty",
    )
    for relative in required_elfs:
        path = recovery_root / relative
        data = path.read_bytes()[:4]
        if data != b"\x7fELF":
            fail(f"expected an ELF binary at {path}, got header {data!r}")


def install_stock_keymint_libs(vendor_root: Path, recovery_root: Path) -> None:
    target_dir = recovery_root / STOCK_KEYMINT_LIB_DIR
    if not target_dir.is_dir() or target_dir.is_symlink():
        fail(f"expected manila-keymint directory is missing: {target_dir}")

    for name in STOCK_KEYMINT_LIBS:
        relative = f"{STOCK_KEYMINT_LIB_DIR}/{name}"
        expected_hash = EXPECTED_PAYLOAD_SHA256[relative]
        source = vendor_root / "system" / "lib64" / name
        require_file(source, minimum_size=4096)
        data = source.read_bytes()
        actual_hash = hashlib.sha256(data).hexdigest()
        if actual_hash != expected_hash:
            fail(
                f"unexpected stock {name} SHA-256: got {actual_hash}, "
                f"expected {expected_hash}"
            )

        destination = recovery_root / relative
        if destination.is_dir() or destination.is_symlink():
            fail(f"unexpected stock keymint target path: {destination}")
        destination.write_bytes(data)
        installed_hash = hashlib.sha256(destination.read_bytes()).hexdigest()
        if installed_hash != expected_hash:
            fail(f"failed to install stock keymint library: {destination}")
        print(f"Installed stock {name} at {relative}")


def inject_chipone_module(vendor_root: Path) -> None:
    module_dir = vendor_root / "lib/modules"
    module = module_dir / CHIPONE_MODULE
    load_file = module_dir / "modules.load.recovery"
    require_file(module, minimum_size=1024)
    require_file(load_file)

    text = load_file.read_text(encoding="utf-8")
    entries = text.splitlines()
    if CHIPONE_MODULE not in entries:
        if text and not text.endswith("\n"):
            text += "\n"
        text += CHIPONE_MODULE + "\n"
        write_text_lf(load_file, text)
        print(f"Added {CHIPONE_MODULE} to {load_file}")
    else:
        print(f"{CHIPONE_MODULE} is already listed in {load_file}")

    if CHIPONE_MODULE not in load_file.read_text(encoding="utf-8").splitlines():
        fail(f"failed to add {CHIPONE_MODULE} to {load_file}")


def apply_modes(recovery_root: Path) -> None:
    for relative in DEVICE_DIRS_0755:
        path = recovery_root / relative
        if not path.is_dir() or path.is_symlink():
            fail(f"expected device directory is missing: {path}")
        os.chmod(path, 0o755)

    for relative in EXECUTABLES_0755:
        path = recovery_root / relative
        require_file(path)
        os.chmod(path, 0o755)

    for relative in INIT_FILES_0750:
        path = recovery_root / relative
        require_file(path)
        os.chmod(path, 0o750)

    for relative in REGULAR_FILES_0644:
        path = recovery_root / relative
        require_file(path)
        if stat.S_IMODE(path.stat().st_mode) != 0o644:
            os.chmod(path, 0o644)


def main() -> None:
    if len(sys.argv) != 3:
        fail(
            f"usage: {sys.argv[0]} "
            "TARGET_VENDOR_RAMDISK_OUT TARGET_RECOVERY_ROOT_OUT"
        )

    vendor_root = Path(sys.argv[1])
    recovery_root = Path(sys.argv[2])

    if not vendor_root.is_dir():
        fail(f"vendor ramdisk root does not exist: {vendor_root}")
    if not recovery_root.is_dir():
        fail(f"recovery root does not exist: {recovery_root}")

    for relative in REQUIRED_TWRP_FILES:
        require_file(recovery_root / relative)

    install_stock_keymint_libs(vendor_root, recovery_root)

    prop_default = recovery_root / "prop.default"
    set_property(
        prop_default, "ro.build.version.security_patch", BUILD_SECURITY_PATCH
    )
    set_property(
        prop_default, "ro.vendor.build.security_patch", VENDOR_SECURITY_PATCH
    )
    set_property(prop_default, "ro.build.version.release", ANDROID_RELEASE)
    set_property(
        prop_default,
        "ro.build.version.release_or_codename",
        ANDROID_RELEASE,
    )
    set_property(prop_default, "ro.build.version.sdk", ANDROID_SDK)

    for relative in STOCK_SERVICE_CONTEXTS:
        path = vendor_root / relative
        require_file(path, minimum_size=0)
        if not path.is_file():
            fail(f"stock service-context file is missing: {path}")
        path.unlink()

    remove_stock_aidl_boot_hal(vendor_root)
    remove_stock_legacy_boot_hal_impl(vendor_root)
    remove_stock_duplicate_servicemanager(vendor_root)

    for relative in TWRP_MOUNT_POINT_LINKS:
        stock_path = vendor_root / relative
        twrp_path = recovery_root / relative
        if not stock_path.is_dir() or stock_path.is_symlink():
            fail(f"stock mount-point directory is missing: {stock_path}")
        if not twrp_path.is_symlink():
            fail(f"expected TWRP mount-point symlink is missing: {twrp_path}")
        twrp_path.unlink()

    inject_chipone_module(vendor_root)

    validate_manifest(recovery_root / "vendor/etc/vintf/manifest.xml")
    validate_crypto_fstab(recovery_root / "system/etc/manila.crypto.fstab")
    validate_twrp_fstab(recovery_root / "system/etc/recovery.fstab")
    validate_common_rc(recovery_root / "init.recovery.common.rc")
    validate_usb_stub(recovery_root)
    validate_init_rc(vendor_root, recovery_root)
    validate_recovery_service_rc(recovery_root)
    validate_wrapper_rc(recovery_root)
    validate_ueventd(recovery_root)
    validate_first_stage_fstabs(vendor_root, "vendor")
    validate_first_stage_fstabs(recovery_root, "recovery")
    validate_boot_hal_impl(recovery_root)
    validate_binaries(recovery_root)

    for relative, expected_hash in EXPECTED_PAYLOAD_SHA256.items():
        path = recovery_root / relative
        actual_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            fail(
                f"payload SHA-256 mismatch for {relative}: "
                f"got {actual_hash}, expected {expected_hash}"
            )

    apply_modes(recovery_root)

    print(
        "Prepared manila stock/TWRP ramdisk boundary: installed stock "
        f"security patches {BUILD_SECURITY_PATCH} / "
        f"{VENDOR_SECURITY_PATCH}, Android {ANDROID_RELEASE} "
        f"SDK {ANDROID_SDK}, removed stock service contexts, duplicate "
        "servicemanager rc, AIDL boot HAL files, and the incompatible "
        "stock Android 13 HIDL boot HAL implementation, installed TWRP's "
        "Android 12.1 android.hardware.boot@1.2-impl in the recovery root, "
        "copied stock libbase/libc++ into manila-keymint, "
        "preserved stock product/system_ext mount points, validated init rc "
        "grammar and TWRP init.rc/servicemanager overrides, enabled chipone "
        "touch module, validated FBE/KeyMint/Gatekeeper inputs"
    )


if __name__ == "__main__":
    main()
