#!/usr/bin/env bash
#
# prepare_sources.sh - Apply manila TWRP 12.1 source patches and fixes.
#
# Run from the root of a synced minimal-manifest-twrp (twrp-12.1) source tree
# before building. Every step is fail-fast: a missing file, a patch that does
# not apply cleanly, or a Python source modifier that cannot find its expected
# source pattern aborts immediately. Running it again after a successful run
# is a no-op.
#
set -Eeuo pipefail

DEVICE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"

die() {
    printf '[manila] ERROR: %s\n' "$*" >&2
    exit 1
}

ANDROID_ROOT="${ANDROID_BUILD_TOP:-}"
if [[ -z "$ANDROID_ROOT" ]] && command -v gettop >/dev/null 2>&1; then
    ANDROID_ROOT="$(gettop 2>/dev/null || true)"
fi
if [[ -z "$ANDROID_ROOT" ]]; then
    CANDIDATE_ROOT="$(cd -- "$DEVICE_DIR/../../.." >/dev/null 2>&1 && pwd)"
    if [[ -d "$CANDIDATE_ROOT/bootable/recovery" ]]; then
        ANDROID_ROOT="$CANDIDATE_ROOT"
    fi
fi
if [[ -z "$ANDROID_ROOT" || ! -d "$ANDROID_ROOT/bootable/recovery" ]]; then
    die "cannot locate the Android source root; export ANDROID_BUILD_TOP first"
fi

RECOVERY_DIR="$ANDROID_ROOT/bootable/recovery"
VOLD_DIR="$ANDROID_ROOT/system/vold"
REBOOT_C="$ANDROID_ROOT/system/core/reboot/reboot.c"
TOOLS_DIR="$DEVICE_DIR/tools"
PATCHES_DIR="$DEVICE_DIR/patches"
DRM_SOURCE="$PATCHES_DIR/graphics_drm.cpp"

for tool in python3 patch; do
    command -v "$tool" >/dev/null 2>&1 || die "required host tool not found: $tool"
done

for path in "$RECOVERY_DIR" "$VOLD_DIR"; do
    [[ -d "$path" ]] || die "required source directory is missing: $path"
done

require_file() {
    [[ -f "$1" ]] || die "required source file is missing: $1"
}

require_file "$DRM_SOURCE"
require_file "$RECOVERY_DIR/data.cpp"
require_file "$RECOVERY_DIR/twrp.cpp"
require_file "$RECOVERY_DIR/twrp-functions.cpp"
require_file "$RECOVERY_DIR/partitionmanager.cpp"
require_file "$RECOVERY_DIR/startupArgs.cpp"
require_file "$RECOVERY_DIR/twrpApex.cpp"
require_file "$RECOVERY_DIR/install/get_args.cpp"
require_file "$RECOVERY_DIR/gui/theme/common/portrait.xml"
require_file "$RECOVERY_DIR/mtp/ffs/MtpDescriptors.cpp"
require_file "$RECOVERY_DIR/minuitwrp/graphics_drm.cpp"
require_file "$VOLD_DIR/Keymaster.cpp"
require_file "$VOLD_DIR/Keymaster.h"
require_file "$VOLD_DIR/KeyStorage.cpp"
require_file "$VOLD_DIR/MetadataCrypt.cpp"
require_file "$VOLD_DIR/KeyUtil.cpp"
require_file "$VOLD_DIR/FsCrypt.cpp"
require_file "$VOLD_DIR/Decrypt.cpp"
require_file "$REBOOT_C"

apply_patch() {
    local name="$1"
    local file="$PATCHES_DIR/$name"

    require_file "$file"

    # GNU patch ignores --reverse under --batch when a patch looks forward
    # applicable ("Unreversed patch detected! Ignoring -R.") and still exits 0.
    # Probe forward with --forward, then reverse with --reverse --force so the
    # two tests cannot silently fall back to the opposite direction.
    if patch --batch --forward --silent --fuzz=0 -d "$RECOVERY_DIR" -p1 --dry-run \
        < "$file" >/dev/null 2>&1; then
        patch --batch --forward --fuzz=0 --no-backup-if-mismatch \
            -d "$RECOVERY_DIR" -p1 < "$file"
        printf '[manila] applied patch: %s\n' "$name"
        return 0
    fi

    if patch --batch --reverse --force --silent --fuzz=0 -d "$RECOVERY_DIR" -p1 --dry-run \
        < "$file" >/dev/null 2>&1; then
        printf '[manila] patch already applied: %s\n' "$name"
        return 0
    fi

    printf '[manila] ERROR: patch does not apply cleanly: %s\n' "$name" >&2
    printf '[manila] patch diagnostics (dry run):\n' >&2
    patch --batch --forward --fuzz=0 -d "$RECOVERY_DIR" -p1 --dry-run < "$file" >&2 || true
    exit 1
}

run_tool() {
    local name="$1"
    shift
    local tool="$TOOLS_DIR/$name"

    require_file "$tool"
    printf '[manila] running %s\n' "$name"
    python3 "$tool" "$@"
}

# 1. Patch TeamWin recovery sources.
apply_patch default_timezone.patch
apply_patch load_default_language_before_decrypt.patch
apply_patch unisoc_fastboot_bootmode.patch
apply_patch single_user_decryption_state.patch
apply_patch hide_unsupported_advanced_actions.patch
apply_patch preserve_boot_fastboot_bcb.patch
apply_patch unisoc_mtp_ffs_v1.patch
apply_patch fix_twrp_apex_loop.patch

# 2. Install the generic KMS/DRM backend for Unisoc sprd-drm.
run_tool install_generic_drm_backend.py \
    "$DRM_SOURCE" \
    "$RECOVERY_DIR/minuitwrp/graphics_drm.cpp"

# 3. Apply direct BCB reboot and battery-status handling.
run_tool install_manila_reboot_bcb.py \
    "$RECOVERY_DIR/twrp-functions.cpp"

run_tool install_manila_battery_status.py \
    "$RECOVERY_DIR/twrp.cpp"

# 4. Apply vold/Keystore2/FBE compatibility fixes.
run_tool install_manila_keystore2_fix.py \
    "$VOLD_DIR/Keymaster.cpp" \
    "$VOLD_DIR/Keymaster.h" \
    "$VOLD_DIR/KeyStorage.cpp" \
    "$VOLD_DIR/MetadataCrypt.cpp" \
    "$VOLD_DIR/KeyUtil.cpp"

run_tool install_manila_metadata_fbe_remount.py \
    "$RECOVERY_DIR/partitionmanager.cpp"

run_tool install_manila_gatekeeper_token_guard.py \
    "$VOLD_DIR/Decrypt.cpp"

run_tool install_manila_fbe_compat.py \
    "$VOLD_DIR/FsCrypt.cpp" \
    "$VOLD_DIR/Decrypt.cpp"

# 5. Preserve the normal reboot target for argument-less `adb reboot`.
run_tool install_manila_adb_reboot.py \
    "$REBOOT_C"

printf '[manila] source patches and Python tools applied successfully\n'
