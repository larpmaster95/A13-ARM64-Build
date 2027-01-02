#!/usr/bin/env bash
# Run from the top of a synced LineageOS 16.0 checkout.
set -eo pipefail
tree=device/lenovo/a5500f
stock=$(realpath "${1:?Pass the path to the Wi-Fi stock boot image}")
test -f build/envsetup.sh && test -f "$tree/AndroidProducts.mk" || { echo 'Wrong source root'; exit 1; }
test -s vendor/opengapps/build/opengapps-packages.mk || { echo "Sync manifests/opengapps.xml first"; exit 1; }
python3 "$tree/tools/mtk.py" "$stock" --prepare
command -v apksigner >/dev/null || { echo "Add Android SDK build-tools to PATH"; exit 1; }
command -v aapt >/dev/null && command -v lzip >/dev/null || { echo "Need aapt and lzip"; exit 1; }
python3 "$tree/tools/play_stage.py"
source build/envsetup.sh
lunch lineage_a5500f-userdebug
test "$(get_build_var PLATFORM_SDK_VERSION)" = 28 || { echo 'Expected Android 9'; exit 1; }
test "$(get_build_var TARGET_ARCH)" = arm
out="$(get_build_var PRODUCT_OUT)"
m -j"${JOBS:-4}" ramdisk systemimage aapt
test -s "$out/ramdisk.img"
test -s "$out/system.img"
python3 "$tree/tools/check_apps.py" "$out/system" "$(get_build_var HOST_OUT_EXECUTABLES)/aapt"
python3 "$tree/tools/check_system.py" "$out/system.img"
dest=$(mktemp -d "$out/a5500f-pie.XXXXXX")
python3 "$tree/tools/mtk.py" "$stock" --ramdisk "$out/ramdisk.img" --output "$dest/boot.img"
cp "$out/system.img" "$dest/"
(cd "$dest" && sha256sum boot.img system.img > SHA256SUMS)
echo "Experimental build in $dest. No installation package generated."
