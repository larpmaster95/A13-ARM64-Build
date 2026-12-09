A13 SM-A136B One UI 7 SELinux diagnostic DSU patch builder
=======================================================
The input must be the original AP release corresponding to the DSU you
collected policies from. The default tag is the original known release;
this assumption is verified by exact image and policy SHA-256 guards.

This is a diagnostic candidate, not a validated ROM release. Offline CIL
compilation and policy database construction passed with the Android init
runtime compilation profile, using the supplied policy collection. The
independent strict build-time neverallow audit has NOT passed; even the
working Alpha64 collection failed that audit. No enforcement, verification,
allow or neverallow rules are edited by this builder. No precompiled policy
binary is supplied. Only two exact source compatibility corrections are made:
- four missing typeattribute declarations in system_ext's 31.0 mapping;
- removal of the duplicate legacy vendor genfscon entry; the original
  narrower Android 15 platform genfscon label remains.

1. Copy the contents of this archive to your existing PRIVATE repository.
   Commit and push. The new workflow and tool folder are separate.
2. Actions > A13 One UI 7 - SELinux DSU diagnostic patch > Run workflow.
   Choose the original AP release used for the DSU. The workflow downloads
   existing split AP assets and checks their SHA-256 checksums. No re-upload.
3. When the workflow succeeds, download A13-SELinux-DSU-Patch.zip and
   SHA256SUMS from the newly created oneui7-selinux-dsu-* release. The patch
   archive contains two rebuilt, developer-signed guest images, not a full DSU.
   Check its SHA-256 against SHA256SUMS before using it.
4. On Windows, open apply-windows.cmd and select the ORIGINAL DSU ZIP and
   the downloaded replacement ZIP. Python streams the untouched guest
   images and both replacements into A13_OneUI7_SELinux_Diagnostic_DSU.zip.
   It checks all image hashes against the source release and patch manifest,
   verifies the final ZIP, and never modifies the input archives.

No Windows WSL, Docker or additional firmware tools needed for the merge.
The Linux image rebuild happens on the private GitHub runner so metadata,
SELinux labels and AVB hashtrees can be verified properly. The user did not
supply the actual DSU/AP images to this chat, so final images cannot be built
here. Allow enough disk space for a second DSU ZIP; the merge uses a
conservative uncompressed bound for its preflight.

Device trust, vendor DSU support on this Samsung model, and boot compatibility
are NOT established. A new developer key is generated if the authorized
A13_AVB_KEY secret is not set. This is not Samsung signing. The host kernel
remains unchanged. Keep the working Alpha64 installation and backups intact;
do not treat the diagnostic candidate as a secure daily-use ROM. No Odin AP
is produced, and the builder does not run ADB or write device partitions.
