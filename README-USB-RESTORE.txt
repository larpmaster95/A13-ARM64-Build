One UI 7 / SM-A136B - Alpha2 USB restoration
Overlay for the previously successful Full Read Recovery 1.9.4 CI repository.
Extract into repo root and replace files. Commit and push. Select the new
workflow name A13 One UI 7 A15BOOT CI (Alpha2 USB restoration) using
oneui7-inputs. Do not rerun an old job. No upload of donor inputs or kernel rebuild.

The exact 5674-byte user-provided A13 USB configfs reference matches Alpha2's
recorded SHA-256, including the old padded file hash. It replaces only
system/etc/init/hw/init.usb.configfs.rc. Companion init.usb.rc is left unchanged
and its reference match is recorded. Source metadata is retained by the existing
manifest rebuild and verified through a full image read. The existing system and
product global ABI restoration is included; the known ODM property edit is
reapplied to the original input, and its integrity metadata regenerated at its
original allocation size. Vendor, kernel, and networking inputs are unchanged.

Local verification: 23 Python unit tests, checksum check against the base
repository, AVB descriptor self-test, actual ODM edit verified with the existing
EXT4 reader. Local e2fsck and real EROFS mounts unavailable; CI performs them.
Full ROM rebuild is required because the USB config is inside EROFS system.img.
Not an AP or a device boot test. No proof the current reboot is USB related.
Do not flash until compatibility and device trust are established.
