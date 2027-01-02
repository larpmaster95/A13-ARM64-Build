$(call inherit-product, $(SRC_TARGET_DIR)/product/full_base.mk)
$(call inherit-product, $(SRC_TARGET_DIR)/product/go_defaults.mk)
$(call inherit-product, vendor/lineage/config/common_mini_tablet_wifionly.mk)
$(call inherit-product, device/lenovo/a5500f/device.mk)

PRODUCT_NAME := lineage_a5500f
PRODUCT_DEVICE := a5500f
PRODUCT_BRAND := Lenovo
PRODUCT_MANUFACTURER := Lenovo
PRODUCT_MODEL := Lenovo A5500-F
PRODUCT_CHARACTERISTICS := tablet
PRODUCT_AAPT_CONFIG := normal large xlarge hdpi tvdpi
PRODUCT_AAPT_PREF_CONFIG := tvdpi
PRODUCT_SHIPPING_API_LEVEL := 19
