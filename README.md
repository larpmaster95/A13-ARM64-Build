# Lenovo A5500-F • Android 9 bring-up

Experimental LineageOS 16.0 device tree for the Wi-Fi tablet only. No bootable ROM or OTA has been validated. CI tests host tools and product inputs and publishes device source only.

## Target

- MT8121 on the MT6582 platform, ARMv7 Cortex-A7, 32-bit Binder, 1 GB RAM.
- Wi-Fi mini tablet product with Android low-memory defaults and 800 × 1280 display at 213 dpi.
- Stock A5500F_A442_000_013_140526_ROW kernel as an initial compatibility probe.
- The stock kernel and recovery share an identical 3.4.67 kernel payload. Lenovo's 201511 archive (SHA-256 c9f2f3a7d5f3df7d722ca58dc463ffc4f58a257fd7c100bd42e4252b9aa9a5f1) omits the top-level mediatek and out trees targeted by kernel/mediatek symlinks. It cannot independently reproduce lvp5_row_wifionly.

## Linux build attempt

Use an isolated, adequately provisioned LineageOS 16 build host with repo, Python 3 for the host tools, and the legacy Android Pie build dependencies. Start inside a new, empty source directory. The manifest sync is large.

```bash
repo init -u https://github.com/LineageOS/android.git -b lineage-16.0 --depth=1
repo sync -c -j4 --no-tags
git clone --single-branch -b lenovo-a5500f-lineage-16.0 https://github.com/larpmaster95/A13-ARM64-Build.git device/lenovo/a5500f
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
