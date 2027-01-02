GAPPS_VARIANT := pico
# Retain the store and services. Omit optional speech and migration tools.
GAPPS_EXCLUDED_PACKAGES += GoogleTTS AndroidMigratePrebuilt GoogleFeedback Turbo Phonesky PrebuiltGmsCore GoogleServicesFramework
LOCAL_PATH := device/lenovo/a5500f
PRODUCT_COPY_FILES += \
    $(LOCAL_PATH)/rootdir/init.mt8121.rc:root/init.mt8121.rc \
    $(LOCAL_PATH)/rootdir/fstab.mt8121:root/fstab.mt8121 \
    $(LOCAL_PATH)/rootdir/ueventd.mt8121.rc:root/ueventd.mt8121.rc

PRODUCT_PROPERTY_OVERRIDES += \
    ro.sf.lcd_density=213 \
    ro.opengles.version=131072 \
    ro.radio.noril=true \
    wifi.interface=wlan0

# Software graphics for initial bring-up. KitKat graphics ABI needs porting.
PRODUCT_PACKAGES += \
    gralloc.default \
    libEGL_swiftshader \
    libGLESv1_CM_swiftshader \
    libGLESv2_swiftshader \
    android.hardware.graphics.allocator@2.0-impl \
    android.hardware.graphics.allocator@2.0-service \
    android.hardware.graphics.mapper@2.0-impl \
    android.hardware.graphics.composer@2.1-impl \
    android.hardware.graphics.composer@2.1-service \
    android.hardware.power@1.0-service \
    android.hardware.power@1.0-impl \
    android.hardware.health@2.0-service \
    android.hardware.light@2.0-service \
    android.hardware.light@2.0-impl

# Staged for ABI testing. Legacy consumers still require integration.
PRODUCT_PACKAGES += liba5500f_compat

# Build from separately synced packages. Do not silently produce a vanilla build.
$(call inherit-product, vendor/opengapps/build/opengapps-packages.mk)

PRODUCT_PACKAGES += A5500FPhonesky A5500FPrebuiltGmsCore A5500FGoogleServicesFramework
