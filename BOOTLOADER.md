# Lenovo A5500-F bootloader checks

The supplied ROW 013 lk.bin is 253,836 bytes with SHA-256
`eab2ded3fdc9574de197bce89ab916e5b4718b02c3d221392046c4e71784d6e6`.
The product in the bootloader is LVP5_ROW_WIFIONLY. Its Fastboot strings include getvar, product, version, partition-size, flash and reboot. No standard OEM or flashing unlock command was identified in this file. This does not establish whether your individual tablet is locked or whether writes would be accepted.

## Windows CMD

Save work, disconnect other Android devices and run from Google's platform-tools folder. These checks restart the tablet and query values without flashing. First verify the model while Android is running.

```bat
adb shell getprop ro.product.device
```

Proceed only for A5500-F.

```bat
adb reboot bootloader
```

If a boot selection menu appears, Volume Up cycles through the options. Volume Down confirms Fastboot Mode. Windows may need a separate bootloader driver. Run the following command alone.

```bat
fastboot devices
```

If the list is empty, stop. If exactly one tablet appears, query it one line at a time.

```bat
fastboot getvar product
fastboot getvar version
fastboot getvar unlocked
fastboot getvar partition-size:boot
fastboot getvar partition-size:recovery
fastboot getvar partition-size:system
fastboot reboot
```

Blank values and unknown-variable responses are inconclusive. The live stock layout has 16 MiB each for boot and recovery and 1,224 MiB for system. The original MediaTek names include BOOTIMG and ANDROID, so the standard aliases may not resolve. Do not test write access by erasing or flashing.

## Installation status

No installation package has been validated for this board. The branch publishes diagnostics, code and a standalone compatibility library. Do not install the donor GSI, write the bootloader or preloader, format eMMC or use the recovery template to wipe partitions. A stock firmware archive cannot replace a backup of your own data and device-specific calibration.

Protocol reference https://android.googlesource.com/platform/system/core/+/pie-dev/fastboot/README.md
