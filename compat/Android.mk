LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := liba5500f_compat
LOCAL_SRC_FILES := legacy.c
LOCAL_CFLAGS := -Wall -Werror -fno-fast-math
LOCAL_MULTILIB := 32
include $(BUILD_SHARED_LIBRARY)
