#!/usr/bin/env bash
# Read-only, operator-authorized ADB diagnostics for the Galaxy A13 5G.
set -euo pipefail
command -v adb >/dev/null || { echo "Install Android platform-tools first."; exit 1; }
# Specify ANDROID_SERIAL when more than one device is attached.
if [ "$(adb get-state 2>/dev/null || true)" != device ]; then
    echo "Connect the A13, enable USB debugging and approve the RSA prompt on the device."
    echo "If stuck during boot, retry with the previously authorized computer."
    exit 2
fi
out="${1:-a13-boot-$(date +%Y%m%d-%H%M%S).txt}"
umask 077
set -o noclobber
{
    echo "A13 ColorOS boot diagnostic"
    adb shell 'uname -r; getenforce; for k in ro.product.model ro.build.version.sdk ro.vendor.build.version.sdk ro.vndk.version ro.zygote ro.product.cpu.abilist ro.product.cpu.abilist32 ro.product.cpu.abilist64 ro.vendor.build.fingerprint ro.system.build.fingerprint sys.boot_completed init.svc.zygote init.svc.zygote_secondary init.svc.surfaceflinger init.svc.apexd init.svc.adbd init.svc.netbpfload init.svc.bpfloader sys.usb.config sys.usb.state sys.usb.configfs sys.usb.controller ro.adb.secure; do printf "%s=" "$k"; getprop "$k"; done'
    echo "DSU status"
    adb shell 'gsi_tool status 2>&1 || true'
    echo "APEX activation (relevant entries only)"
    adb shell 'ls /apex 2>/dev/null | grep -E "tethering|adbd|vndk|runtime|art" || true'
    echo "Selected boot events (review before sharing)"
    adb logcat -d -b main -b system -b crash -t 4000 -v brief 2>&1 | grep -iE 'system_server|SystemServer|zygote|apexd|bpfloader|netbpfload|libbpf|UsbDeviceManager|configfs|adbd|surfaceflinger|avc: denied|FATAL EXCEPTION|CANNOT LINK EXECUTABLE|VINTF|hwservicemanager|DeadObjectException' | tail -n 350 || true
} > "$out"
echo "Saved $out. Review for personal information before sharing."
