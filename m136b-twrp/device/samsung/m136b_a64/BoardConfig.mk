# ARM32 userspace on the stock ARM64 kernel (A64).
TARGET_ARCH := arm
TARGET_ARCH_VARIANT := armv7-a-neon
TARGET_CPU_VARIANT := cortex-a53
TARGET_CPU_ABI := armeabi-v7a
TARGET_CPU_ABI2 := armeabi
TARGET_USES_64_BIT_BINDER := true
include device/samsung/m136b_common/BoardConfigCommon.mk
TW_DEVICE_VERSION := M136B-R1-A64
