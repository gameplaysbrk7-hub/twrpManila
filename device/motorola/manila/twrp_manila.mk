#
# Copyright (C) 2026 The Android Open Source Project
#
# SPDX-License-Identifier: Apache-2.0
#

DEVICE_PATH := device/motorola/manila

# 64-bit recovery userspace.
$(call inherit-product, $(SRC_TARGET_DIR)/product/core_64_bit.mk)

# Base AOSP product. Required to populate TARGET_ROOT_OUT used by recovery packaging.
$(call inherit-product, $(SRC_TARGET_DIR)/product/full_base_telephony.mk)

# Android devices without a dedicated recovery partition use the generic
# ramdisk model and place recovery resources in vendor_boot.
$(call inherit-product, $(SRC_TARGET_DIR)/product/generic_ramdisk.mk)

# TWRP common configuration.
$(call inherit-product, vendor/twrp/config/common.mk)

# Device-specific configuration.
$(call inherit-product, device/motorola/manila/device.mk)

PRODUCT_DEVICE := manila
PRODUCT_NAME := twrp_manila
PRODUCT_BRAND := motorola
PRODUCT_MODEL := moto g35 5G
PRODUCT_MANUFACTURER := motorola

PRODUCT_GMS_CLIENTID_BASE := android-motorola

PRODUCT_BUILD_PROP_OVERRIDES += \
    PRIVATE_BUILD_DESC="ums9620_2h10_native-user 13 VUOAS35.116-151-3 07db47 release-keys"

BUILD_FINGERPRINT := motorola/manila_g/manila:13/VUOAS35.116-151-3/07db47:user/release-keys
