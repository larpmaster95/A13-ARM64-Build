A13 One UI 7: ODM-only ABI repair, from the prior AP release.

Extract this ZIP into the existing private A13-ARM64-Build repository root.
Commit and push. Run the separate workflow named:
  A13 One UI 7 ODM-only ABI repair (reuse existing AP)
It uses the exact existing oneui7-ap-48158051765-1 release, no new uploads.
The workflow checks all three exact release parts and whole AP, edits only the
ODM property file, signs the new ODM and vbmeta images with a developer key,
verifies unchanged partition hashes and roundtrips the new AP and delta.

On success download A13-ABI-ODM.xdelta, repair-report.json and apply-delta.py
from the new private release. Obtain xdelta3.exe from the official project:
https://github.com/jmacd/xdelta/releases
Put the three downloads and xdelta3.exe next to your original merged AP.
From CMD in that directory run:
python apply-delta.py A136B_OneUI7_ARM64_EXPERIMENTAL_AP.tar --xdelta .\xdelta3.exe
Requires Python 3.11+ and enough space for one new AP (~4 GB); no extracting
multi-gigabyte partition files on Windows, no full AP download. Original kept.

Limitations: no original private key is available. The workflow makes a fresh
RSA4096 developer key, keeps AVB flags zero, retains direct hashtree descriptors
for unchanged partitions, and does not disable integrity checking. A new key
is not proof of device trust. This is an offline ABI-only experiment, not a
proven boot fix. It does not address potential early kernel or mount failures,
zygote configuration, or other framework issues. The original reference ODM
in this package is a regression test fixture, NOT a standalone Odin image.
