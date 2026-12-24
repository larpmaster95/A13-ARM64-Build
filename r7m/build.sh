#!/bin/bash
set -euo pipefail
bt=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)
android=$(find "$ANDROID_HOME/platforms" -name android.jar | sort -V | tail -1)
export PATH="$bt:$PATH"
x=stub/de/robv/android/xposed
mkdir -p "$x/callbacks" classes api assets res/values dex release
# Compile-only API declarations. LSPosed supplies the implementation.
echo 'package de.robv.android.xposed; public interface IXposedHookLoadPackage {void handleLoadPackage(de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam p) throws Throwable;}' > "$x/IXposedHookLoadPackage.java"
echo 'package de.robv.android.xposed.callbacks; public class XC_LoadPackage {public static class LoadPackageParam {public String packageName, processName;}}' > "$x/callbacks/XC_LoadPackage.java"
echo 'package de.robv.android.xposed; public class XC_MethodHook {public class Unhook {} public static class MethodHookParam {public Object thisObject; public Object[] args; public native boolean hasThrowable(); public native Throwable getThrowable(); public native void setResult(Object obj);} protected void afterHookedMethod(MethodHookParam p) throws Throwable {}}' > "$x/XC_MethodHook.java"
echo 'package de.robv.android.xposed; public class XposedHelpers {public static native XC_MethodHook.Unhook findAndHookMethod(Class<?> c,String name,Object... params);}' > "$x/XposedHelpers.java"
javac --release 8 -d api "$x"/*.java "$x"/callbacks/*.java
javac --release 8 -cp "api:$android" -d classes Guard.java
cat > Test.java <<'JAVA'
package dev.a13.r7m;
public class Test {
    public static void main(String[] args) {
        Throwable e = new IllegalArgumentException("NetworkCapability 37 out of range");
        StackTraceElement a = new StackTraceElement("android.net.NetworkCapabilities","checkValidCapability","NetworkCapabilities.java",2527);
        StackTraceElement b = new StackTraceElement("com.google.android.gms.gcm.connection.ConnectivityManagerVariantImplAsync$AvailableNetworksMonitor","h","gms",28);
        e.setStackTrace(new StackTraceElement[]{a,b});
        assert Guard.matches(37,e);
        assert !Guard.matches(38,e);
        assert !Guard.matches(37,new IllegalArgumentException("other"));
        e.setStackTrace(new StackTraceElement[]{a});
        assert !Guard.matches(37,e);
    }
}
JAVA
javac --release 8 -cp "api:classes:$android" -d api Test.java
java -ea -cp "api:classes:$android" dev.a13.r7m.Test
echo dev.a13.r7m.Guard > assets/xposed_init
echo '<resources><string-array name="scope"><item>com.google.android.gms</item></string-array></resources>' > res/values/arrays.xml
cat > AndroidManifest.xml <<'XML'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.a13.r7m" android:versionCode="1" android:versionName="7m">
<uses-sdk android:minSdkVersion="35" android:targetSdkVersion="35"/>
<application android:label="A13 R7m • GCM compatibility" android:allowBackup="false">
<meta-data android:name="xposedmodule" android:value="true"/>
<meta-data android:name="xposedminversion" android:value="82"/>
<meta-data android:name="xposeddescription" android:value="A146PXXUBEYF5 on a13x only. Handles unsupported capability 37 removal by Play services."/>
<meta-data android:name="xposedscope" android:resource="@array/scope"/>
</application></manifest>
XML
aapt2 compile --dir res -o res.zip
aapt2 link -I "$android" --manifest AndroidManifest.xml -A assets -o base.apk res.zip
d8 --lib "$android" --classpath api --min-api 35 --output dex classes/dev/a13/r7m/*.class
zip -jq base.apk dex/classes.dex
zipalign -f 4 base.apk aligned.apk
pass=$(openssl rand -hex 24)
export pass
keytool -genkeypair -alias r7m -keystore "$RUNNER_TEMP/r7m.p12" -storepass:env pass -keyalg RSA -keysize 3072 -validity 3650 -dname "CN=A13 R7m development"
apk=release/A13-OneUI7-R7m.apk
apksigner sign --ks "$RUNNER_TEMP/r7m.p12" --ks-pass env:pass --v4-signing-enabled false --out "$apk" aligned.apk
apksigner verify --print-certs "$apk"
rm "$RUNNER_TEMP/r7m.p12"
cp README.md release/
(cd release && sha256sum *.apk README.md > SHA256SUMS)
