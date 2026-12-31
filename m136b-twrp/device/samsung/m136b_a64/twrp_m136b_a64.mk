$(call inherit-product, $(SRC_TARGET_DIR)/product/base.mk)
$(call inherit-product, device/samsung/m136b_common/device.mk)
$(call inherit-product, vendor/twrp/config/common.mk)
PRODUCT_NAME := twrp_m136b_a64
PRODUCT_DEVICE := m136b_a64
PRODUCT_BRAND := samsung
PRODUCT_MODEL := SM-M136B
PRODUCT_MANUFACTURER := Samsung
