# Lenovo A5500-F • Android 9 bring-up

Experimental LineageOS 16.0 device tree for the Wi-Fi tablet only. No bootable ROM or OTA has been validated. CI runs component tests and publishes source, the compatibility library and measurements. There is no flashable output.

[Read-only Fastboot checks and installation status](BOOTLOADER.md)

## Target

- MT8121 on the MT6582 platform, ARMv7 Cortex-A7, 32-bit Binder, 1 GB RAM.
- Wi-Fi mini tablet product with Android low-memory defaults and 800 × 1280 display at 213 dpi.
- Stock A5500F_A442_000_013_140526_ROW kernel as an initial compatibility probe.
- The stock kernel and recovery share an identical 3.4.67 kernel payload. Lenovo's 201511 archive (SHA-256 c9f2f3a7d5f3df7d722ca58dc463ffc4f58a257fd7c100bd42e4252b9aa9a5f1) omits the top-level mediatek and out trees targeted by kernel/mediatek symlinks. It cannot independently reproduce lvp5_row_wifionly.

## Linux build attempt

Use an isolated, adequately provisioned LineageOS 16 build host with repo, Git LFS installed and enabled, Python 3 for the host tools, and the legacy Android Pie build dependencies. Start inside a new, empty source directory. The manifest sync is large.

```bash
repo init -u https://github.com/LineageOS/android.git -b lineage-16.0 --depth=1
git clone --single-branch -b lenovo-a5500f-lineage-16.0 https://github.com/larpmaster95/A13-ARM64-Build.git device/lenovo/a5500f
mkdir -p .repo/local_manifests
cp device/lenovo/a5500f/manifests/opengapps.xml .repo/local_manifests/
git lfs version
repo sync -c -j4 --no-tags
export A5500F_PICO_ZIP=/absolute/path/open_gapps-arm-9.0-pico-20220215.zip
export A5500F_MTG_ZIP=/absolute/path/MindTheGapps-9.0.0-arm-20230922_081043.zip
bash device/lenovo/a5500f/tools/build.sh /absolute/path/to/stock/boot.img
```

The build checks the exact stock SHA-256 and byte-identical repack, prepares a local kernel, then requests ramdisk and systemimage. Only the custom packing step produces the MTK ROOTFS container. Generic bootimage output is unsuitable. The script checks expanded system size and boot size. No firmware binaries are redistributed. Do not flash these development outputs.

## Local checks from this directory

```bash
python3 -m unittest discover -s tests -v
python3 tools/mtk.py /absolute/path/to/stock/boot.img
python3 tools/compare.py /path/to/system/lib /path/to/vendor/lib > comparison.csv
```

The comparison uses GNU readelf and the stock 631-name import baseline. Name matches cannot prove ABI or runtime compatibility.

## Unresolved work

1. Verify kernel binder, namespaces, SELinux and seccomp filter compatibility with Pie. No kernel configuration was embedded in the stock image. Keep enforcement enabled.
2. Confirm early init device nodes and MTK mount handling. Live cache and data use mmcblk0p7 and p8. The recovery template instead points to protect_f and protect_s. Do not reuse it. The USRDATA and BMTPOOL scatter entries also differ from the running tablet. Recovery, formatting and OTA packaging are intentionally excluded.
3. Validate the software display path and HWC adapter. Mali r4p0 and MTK's composer require legacy graphics interfaces. Wi-Fi, Bluetooth, audio, sensors, camera, USB, charging and device SELinux policy still need board integration.
4. Check that the actual build fits 1,224 MiB of system and 16 MiB of boot. No hardware boot test has run.

## Pie reference measurement

The second CI job checks Andy Yan's 2019-10-17 ARM A-only vanilla LineageOS 16.0 image against its published SHA-256. It uses read-only debugfs to compare 32-bit exports. No proprietary binaries or downloadable ROM are included in the report. The remaining-symbol model assumes the original Lenovo Mali, M4U, GLES and display processing providers are retained. It does not guarantee those providers can load or that any of their transitive dependencies work. A Treble image is only a framework reference for this pre-Treble device.

Source https://sourceforge.net/projects/andyyan-gsi/files/lineage-16.x/lineage-16.0-20191017-UNOFFICIAL-treble_arm_avN.img.xz/download

## Size and C compatibility trials

The unmodified reference is 1,313,583,104 bytes. The stock partition holds 1,283,457,024 bytes. CI makes a temporary copy, attempts an exact-size resize with all apps intact, and checks filesystem integrity before and after a successful resize. The estimate remained unchanged after omitting eight optional apps in a previous discarded trial. Read fit.json for the outcome, including any resize failure. Only the measurement report is retained. This tests space, not Android runtime behavior.

The first comparison found 21 unmatched names assuming the private Lenovo providers are retained. The compatibility library implements three 32-bit atomic helpers and __isnanf. The device build stages the library. It is not linked into any Lenovo binary. The other 17 names and runtime integration remain open. In particular, do not substitute empty BufferQueue or GraphicBuffer constructors.

## Google apps

The intended private source build uses Open GApps Pico for ARM, excluding optional speech, feedback, migration and Turbo modules. The Play Store is Phonesky. The build checks the staging tree for com.android.vending, com.google.android.gms and com.google.android.gsf using aapt. The build verifies API 28 APK signatures against the recorded reference certificate. Use Python 3.11+, lzip and SDK build-tools on PATH for the packaging tools. Google sign-in and device certification are unverified. Do not publish proprietary packages without redistribution rights.

CI checks the SHA-256 of the Open GApps ARM 9.0 Pico 20220215 release, inventories APK lengths without running the installer, then selects the Services Framework and 240 dpi Play services APKs. The Pico store failed Android 9 signature verification, so the store is selected separately from the pinned MindTheGapps ARM 9.0.0 20230922 release. The private build stages these three packages as presigned modules instead of the default three Open GApps modules. It uses aapt and apksigner for identity and signature checks, stages the APKs under priv-app on a temporary ext4 copy, verifies SHA-256 readback, and runs e2fsck. No Android package code runs. No app binaries or modified filesystem are published. The trial can omit optional apps on the temporary copy. This is a packaging test only. The complete package set, privileges, vendor libraries and compiled output can require more space. See play-fit.json for the exact omissions and outcome.

Source https://github.com/opengapps/aosp_build


## Stock cache

The supplied ROW cache.img (SHA-256 572ac12ff2d1ca61a117e8119c658593971e685f5d50f0fd319e45cd803d6c0b) is a sparse 256 MiB ext4 filesystem with an empty lost+found. Its 65,536 blocks of 4096 bytes match the cache partition. It does not contribute to system space. No repartitioning or cache writes are needed for the host checks.

Play Store input https://github.com/MindTheGapps/9.0.0-arm/releases
