# SM-M136B TWRP R1 — dual-ABI device-tree starter

**Status:** source configurations and host-side extraction/checks tested; TWRP
compilation and hardware bring-up not yet performed. No flashable recovery image
is included. This package never writes to a phone.

## Two products

| Lunch target | Recovery ELF | Kernel | Use |
| --- | --- | --- | --- |
| twrp_m136b_a64-eng | ARM32 | ARM64, COMPAT enabled | Stock A64 firmware |
| twrp_m136b_arm64-eng | AArch64 | Same ARM64 kernel | ARM64 recovery experiments / later ARM64 One UI |

A64 refers to 32-bit Android userspace with a 64-bit kernel and Binder interface.
For ARM64 recovery the primary ABI is AArch64, with ARM32 secondary compatibility
in the build configuration. Both profiles deliberately share one stock hardware
base; an ARM64 Android installation is not required just to develop an ARM64
recovery. The recovery's userspace runs separately from Android.

## Exact donor

- Model SM-M136B; stock internal device a13x, platform MT6833.
- Stock recovery firmware M136BXXSCDYG1, Android 12, vendor API 31,
  August 2025 security patch. The supplied recovery is a 40 MiB padded image.
- The stock boot and recovery kernels are byte-identical. The loose kernel
  in the archive differs, and is intentionally not selected.
- ARM64 Linux 4.14.186-28583815, CONFIG_COMPAT=y.
- Stock Android recovery executable is ARM ELF32.
- Header v2; 2048-byte page; board field SRPUH17A012.
- Kernel load 0x40080000; ramdisk load 0x51100000; tags and DTB 0x47c80000.
- Embedded DTB 142697 bytes; embedded recovery DTBO 106638 bytes.
  Use the embedded DTBO rather than the padded standalone DTBO.
- F2FS userdata; logical ext4 system/vendor/product/odm/system_ext;
  stock file-based data encryption is present.
- Stock AVB footer retained in the audit, not reused as a custom image signature.
- Detailed hashes and structural values: stock-audit.json.

## Requirements

A synchronized TWRP Android 12.1 AOSP build tree, Linux workstation with
the ordinary Android build dependencies, Python 3.9+ and python-lz4.
A normal TWRP/AOSP source checkout and compilation require substantially more
storage than the 19 GiB available in the authoring environment.
Use an appropriately provisioned developer workstation. The source baseline is:
https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp/tree/twrp-12.1

For local builds the extractor reads your original supplied archive without modifying it. The private CI branch includes only the three necessary extracted payloads (kernel, DTB and recovery DTBO), not the full stock recovery or firmware archive. See ci/README.md.

Example for an already synchronized TWRP tree:

    ./build-both.sh "$HOME/twrp-12.1" "/path/to/M136b files dtb and stock recov.zip" both

Optional single profile: replace both with a64 or arm64.
Set JOBS to the number of compile workers appropriate for the machine.
Set PYTHON if the default python3 does not have lz4.frame.

The script installs three device directories, extracts the shared payloads locally,
selects separate OUT_DIR values, compiles recoveryimage for each requested
product, validates the generated image and only then copies it to results/.
Outputs, if the build succeeds, have LAB in their filenames and include logs.

First-time source initialization, if needed (the build host needs external
network access, repo installed and substantial free disk space):

    mkdir -p "$HOME/twrp-12.1"
    cd "$HOME/twrp-12.1"
    repo init --depth=1 -u https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp.git -b twrp-12.1
    repo sync -c -j4

## R1 limitations and next development steps

This is a bring-up source tree, not a daily-use recovery. The device has not
been tested with either variant. UI pixel format, theme, display, brightness,
touch controller, USB behavior, logical mount behavior, physical flash sizes,
and dynamic partition group geometry are not fully verified. No super image
should be built without the actual partition layout. The active fstab is
deliberately minimal: encrypted userdata, metadata, raw boot targets and
security-sensitive partitions are not exposed. FBE decryption is not implemented;
the storage/wipe/backup/restore UI must not be treated as operational in R1.
The mount flags are a bring-up choice, not a security guarantee.

R1 uses normal AVB configuration and a standard development signing key for
local lab artifacts. A development signature is NOT trusted Samsung firmware
authorization. An image that passes the structural checker is not necessarily
bootable or suitable for installation. No bootloader bypass or verified-boot
disabling steps are provided.

The ZIP's source build is M136BXXSCDYG1. If the physical phone has a later
build, especially M136BXXSFDZE4, use the matching stock firmware for your next
revision; do not assume an older R1 image is compatible. The extractor rejects a
different build or mismatched kernel/DTB to prevent silent donor mixing.

Read-only device information useful for the next revision, from a phone with
authorized ADB already enabled:

    adb shell getprop ro.product.model
    adb shell getprop ro.product.device
    adb shell getprop ro.build.PDA
    adb shell getprop ro.product.cpu.abilist
    adb shell uname -m

Additional useful artifacts: exact current stock recovery and boot, official
partition map (PIT) or a read-only super partition metadata report, and display/
touch diagnostics. Do not submit identifiers such as IMEI or serial numbers.

## Host-side tests

    M136B_STOCK="/path/to/M136b files dtb and stock recov.zip" \
      python3 -m unittest discover -s tests -v

Tests executed on the attachment:
- parse v2 header and stock ARM32 recovery: PASS
- compare extracted kernel/DTB/DTBO byte-for-byte and audit JSON: PASS
- reject invalid/truncated images: PASS
- reject the unmodified stock recovery as both TWRP variants: PASS

These are parser/extraction tests only. No TWRP compile, hardware boot,
touchscreen, decryption, or signature trust test has been performed.

References:
- AOSP boot image v2 layout: https://source.android.com/docs/core/architecture/bootloader/boot-image-header
- AOSP DTB configuration: https://source.android.com/docs/core/architecture/bootloader/dtb-images
- TWRP source baseline: https://github.com/minimal-manifest-twrp/platform_manifest_twrp_aosp/tree/twrp-12.1
