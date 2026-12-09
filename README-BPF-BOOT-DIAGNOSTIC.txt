A13 SM-A136B One UI 7 BPF startup diagnostic
============================================

NOT a production ROM or a proven boot fix. This is a controlled experiment to distinguish a BPF-triggered Android reboot from a failure before BPF runs. It does not fake a boot logo, disable verity, modify SELinux policy, alter storage encryption or skip the BPF loader. A failing BPF loader can still leave Android unable to boot. Restore the normal reboot directive in any production build.

GitHub Actions (recommended if Windows disk space is limited):
1. Extract this ZIP into the existing private repository. Commit and push.
2. Choose A13 One UI 7 - BPF boot diagnostic (reuse latest AP).
3. Enter the tag of the LATEST full AP release from the USB + Zygote import fix workflow, e.g. oneui7-ap-<run id>-<attempt>. Do not choose the earlier ABI-only or original failing AP by accident. The source SHA-256 is checked against release manifests.
4. The workflow modifies only the exact a15_boot netbpfload.rc line requesting an automatic reboot when bpfloader fails. The source BPF RC and tethering APEX must match the supplied original reference. All other filesystem entries are compared for equality, the other four logical partitions retain their hashes, and the original kernel is kept. The system partition is regenerated and integrity metadata is regenerated with verification enabled. An existing authorized developer key can be supplied via A13_AVB_KEY; otherwise a fresh developer key is generated, and device acceptance remains unknown. No donor or kernel build is required. The workflow is untested end-to-end; local tests cover the exact RC and fail-closed revision checking.
5. If the release contains a delta, download it, repair-report.json and apply-delta.py. With your latest source AP and xdelta3.exe, run:
   python apply-delta.py A136B_OneUI7_ARM64_EXPERIMENTAL_AP.tar --xdelta .\xdelta3.exe
   If there is no delta, download the split full AP and both checksum manifests, then join parts in numeric order (copy /b in CMD). Verify the final SHA-256 against SHA256SUMS.

Linux local equivalent (advanced, not Windows-native):
Install Docker, Python 3 with cryptography, xdelta3, openssl, and EROFS tools v1.9.4 using install-erofs.sh; load the EROFS kernel module; build the tools container using:
   docker build -t a13-alpha62-tools:local oneui7-bootprobe/alpha64-tools
   python3 -u oneui7-bootprobe/bootprobe.py /path/to/latest/oneui7/AP.tar
At least 24 GiB free after input AP exists. Do not run on a Windows filesystem mount that lacks Linux ownership and permissions. No direct device writes or automatic flashing. Never overwrite original AP files.

If the boot image from the earlier v0.6 transplant was not tested, that remains a separate experiment. A different logo by itself is not proof of successful BPF, kernel, or Android initialization. A changed reboot reason, recovery kernel log, or logcat is stronger evidence. A remaining reboot could be vold, SELinux, mount/AVB, or kernel-related. The diagnostic deliberately leaves the vold reboot rule intact.
