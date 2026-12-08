Extract this update into the existing private A13-ARM64-Build repository.
Replace files; commit and push. Run A13 One UI 7 AP CI using oneui7-inputs.
No input upload or kernel rebuild is necessary.

The previous metadata repair relied on the host filesystem allowing Android
xattrs. This revision keeps a source manifest and feeds exact source metadata
to mkfs.erofs via a PAX tar archive. Content and topology must match at the
copy step; the final mounted EROFS must match the full expected inventory.
The actual roundtrip smoke test runs before input download. Failure details
are printed in the job log, no Actions artifact storage required.

On success only, the AP will be published as numbered parts in a private
repository prerelease (oneui7-ap-RUNID-ATTEMPT). Download all parts and both
SHA256 files. This requires repository workflow contents:write permission.
Use join-ap.py from this patch to reconstruct and verify the AP.
No actual device boot, Android 15 networking compatibility, or signing trust
is established by these offline checks. Do not flash an unverified image.
