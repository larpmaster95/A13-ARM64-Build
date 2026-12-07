A13 One UI 6.1 ARM64 Alpha 5 — offline candidate / audit

Use Python 3.9+ on Windows. No WSL or GitHub Actions needed.
Keep the Alpha 4 package and the original DYK2 restore files.
Run from CMD in this extracted folder:
  python build_alpha5.py --collect-apex --build

This asks for the existing Alpha3/4 DSU ZIP, stock collector ZIP, dependency ZIP,
and existing e2fs-tools usr/sbin directory (debugfs and e2fsck). It only uses ADB
for read-only pulls of missing APEX libraries. Use the phone in Alpha 4, not
One UI 4.1; the known five library hashes must match. Files already in runtime-libs
are reused. If ADB is unavailable, supply all seven APEX libraries in runtime-libs.
Without --build, the script does a read-only audit and produces a report only.
No device writes, no policy changes, no encryption or lockscreen modifications.

Output: Alpha5-output/Alpha5-report.json and, if every check passes,
A13-OneUI61-ARM64-Alpha5-OFFLINE-CANDIDATE.zip. DO NOT FLASH yet.
The stock and donor init definitions must match after removing comments/whitespace.
If they differ, the two RC files are exported for review and the builder stops.
The candidate uses the original Samsung stock A13 vold and 28 additional stock
ARM32 libraries; existing donor libraries are never overwritten. All unaffected
filesystem paths, content, symlinks, mode, uid/gid, xattrs and regular-file mtime
are compared before/after. e2fsck is run read-only. No physical partitions touched.
Allow at least 11 GiB free disk space. The input archives are not modified.

Local checks: syntax, real stock payload hashes/ELF parser, five APEX hashes and
patch-command generation passed. No full-sized image or Windows e2fs-tools are
available in the authoring environment: actual debugfs edits and boot are untested.
Symbol-name matching cannot prove versioned symbol or linker namespace resolution,
initialization behavior, key compatibility, or security. Do not use personal data
in an experimental ROM. Send the report even if the builder stops.
