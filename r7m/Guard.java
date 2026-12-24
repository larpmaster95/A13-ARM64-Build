package dev.a13.r7m;
import android.net.NetworkRequest;
import android.os.Build;
import de.robv.android.xposed.*;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public final class Guard implements IXposedHookLoadPackage {
    static boolean matches(int cap, Throwable problem) {
        if (cap != 37 || !(problem instanceof IllegalArgumentException)
            || !"NetworkCapability 37 out of range".equals(problem.getMessage())) return false;
        boolean validator = false;
        for (StackTraceElement frame : problem.getStackTrace()) {
            String name = frame.getClassName();
            if (name.equals("android.net.NetworkCapabilities") &&
                frame.getMethodName().equals("checkValidCapability")) validator = true;
            if (validator && name.equals("com.google.android.gms.gcm.connection.ConnectivityManagerVariantImplAsync$AvailableNetworksMonitor"))
                return true;
        }
        return false;
    }
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam pkg) throws Throwable {
        if (!"com.google.android.gms".equals(pkg.packageName) || !"com.google.android.gms".equals(pkg.processName)
            || Build.VERSION.SDK_INT != 35 || !"a13x".equals(Build.DEVICE)
            || !Build.FINGERPRINT.contains("/a13x:15/AP3A.240905.015.A2/A146PXXUBEYF5:")) return;
        XposedHelpers.findAndHookMethod(NetworkRequest.Builder.class, "removeCapability",
            int.class, new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) {
                    if (p.hasThrowable() && matches((Integer)p.args[0], p.getThrowable())) {
                        // The OS rejected the number before changing the builder.
                        p.setResult(p.thisObject);
                    }
                }
            });
    }
}
