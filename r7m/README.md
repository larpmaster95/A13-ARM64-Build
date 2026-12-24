# A13 5G • One UI 7 R7m

Experimental LSPosed compatibility module for the SM-A136B running the A146PXXUBEYF5 Android 15 port. This release contains no firmware. Keep the existing R6g or R7l DSU and its original backup.

## Use

Only use this in the matching guest if LSPosed with legacy module support is already working there. Installing the APK alone has no effect. It has no launcher or permissions. Enable A13 R7m in the guest module manager and select Google Play services only. Restart the guest and check notifications and Wi-Fi. Disable the module and restart to revert. A fresh CI signing key is used each run, so uninstall any previous copy before replacing it. Do not flash this APK.

## Scope

The R7 crash sample contained repeated exceptions in the GCM available networks monitor. The installed compatibility networking stack rejected removing capability 37. The module lets the original method run first. Only if the matching validator throws that exact exception from that monitor does the hook return the original builder. It never adds a capability. It does not change the system network policy or patch Google APKs.

The package name, process, device, SDK, build fingerprint and stack are checked. Other versions can remain unaffected even when enabled. Hardware behavior is unverified. No direct SystemUI crash was identified in the supplied R7 sample. This cannot repair a boot loop before Play services starts. Camera vendor metadata, GPU and factory app errors are separate. Use the working DSU backup for rollback. The previous native AP is experimental.

## Build

Run bash build.sh from r7m in a clean Linux checkout with JDK 17, Android SDK platform and build tools 35 or newer, ANDROID_HOME, RUNNER_TEMP, openssl and zip. The API declarations are compile-only. The module requires the actual runtime in the guest. The workflow triggers only on changes under r7m or to its own workflow on this branch.
