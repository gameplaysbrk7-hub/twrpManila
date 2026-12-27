#
# Copyright (C) 2026 The Android Open Source Project
#
# SPDX-License-Identifier: Apache-2.0
#

LOCAL_PATH := device/motorola/manila

# The device uses dynamic logical partitions, but this recovery build must not
# try to assemble a replacement super image.
PRODUCT_USE_DYNAMIC_PARTITIONS := true
PRODUCT_BUILD_SUPER_PARTITION := false

# Build the HIDL BootControl implementation against the same Android 12.1
# userspace as fastbootd. manila_boot_hal_recovery copies its output into the
# recovery root at system/lib64/hw/android.hardware.boot@1.0-impl-1.2.so,
# overlaying the incompatible stock Android 13 build removed from the seeded
# vendor ramdisk by prepare_recovery_ramdisks.py.
PRODUCT_PACKAGES += android.hardware.boot@1.2-impl
TARGET_RECOVERY_DEVICE_MODULES += manila_boot_hal_recovery

# Keep the product lean: the stock first-stage fstab and vendor kernel modules
# are injected into the recovery root by BOARD_RECOVERY_IMAGE_PREPARE.
PRODUCT_SOONG_NAMESPACES += \
    $(LOCAL_PATH)
