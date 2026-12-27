#
# Copyright (C) 2026 The Android Open Source Project
#
# SPDX-License-Identifier: Apache-2.0
#

LOCAL_PATH := $(call my-dir)

ifeq ($(TARGET_DEVICE),manila)
include $(call all-subdir-makefiles,$(LOCAL_PATH))

# TWRP builds the Android 12.1-compatible HIDL boot control implementation
# used by fastbootd. Install it into the recovery root at the path searched by
# the HIDL passthrough loader; prepare_recovery_ramdisks.py removes the
# incompatible stock Android 13 build from the seeded vendor ramdisk first.
LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := manila_boot_hal_recovery
LOCAL_MODULE_TAGS := optional
LOCAL_REQUIRED_MODULES := android.hardware.boot@1.2-impl
LOCAL_MODULE_PATH := $(TARGET_RECOVERY_ROOT_OUT)
LOCAL_POST_INSTALL_CMD := \
    mkdir -p $(TARGET_RECOVERY_ROOT_OUT)/system/lib64/hw && \
    cp -f $(TARGET_OUT_VENDOR_SHARED_LIBRARIES)/hw/android.hardware.boot@1.0-impl-1.2.so \
        $(TARGET_RECOVERY_ROOT_OUT)/system/lib64/hw/android.hardware.boot@1.0-impl-1.2.so
include $(BUILD_PHONY_PACKAGE)
endif
