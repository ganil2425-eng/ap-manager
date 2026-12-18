package mpmanager.privguard;

import android.content.Context;
import android.content.pm.PackageManager;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Runtime & DEX-redirected Privacy Guard hook injected into patched APKs.
 *
 * <p>Prevents {@link SecurityException} crashes and permission lockouts when sensitive
 * permissions (such as GPS Location) are stripped from {@code AndroidManifest.xml},
 * returning virtual coordinates or clean stubbed responses instead.</p>
 *
 * <p>Avoids lambdas/Java 16+ constructs so the lifted DEX runs cleanly on low minSdk devices.</p>
 */
public final class PrivGuardHook {

    private static final Set<String> BLOCKED_PERMS = new HashSet<String>();
    private static volatile boolean blockLocation = false;
    private static volatile boolean fakeGrant = true;
    private static volatile double mockLat = 0.0d;
    private static volatile double mockLon = 0.0d;
    private static volatile boolean installed = false;

    private PrivGuardHook() {}

    public static void install(String blockedCsv, boolean grantSpoof, double lat, double lon) {
        if (installed) return;
        fakeGrant = grantSpoof;
        mockLat = lat;
        mockLon = lon;
        if (blockedCsv != null && !blockedCsv.isEmpty()) {
            String[] parts = blockedCsv.split(",");
            for (int i = 0; i < parts.length; i++) {
                String p = parts[i].trim();
                if (!p.isEmpty()) {
                    BLOCKED_PERMS.add(p);
                    if (p.contains("LOCATION")) {
                        blockLocation = true;
                    }
                }
            }
        }
        installPmCheckProxy();
        installed = true;
    }

    public static boolean isPermissionBlocked(String perm) {
        return perm != null && BLOCKED_PERMS.contains(perm);
    }

    public static int safeCheckSelfPermission(Context ctx, String perm) {
        if (fakeGrant && isPermissionBlocked(perm)) {
            return PackageManager.PERMISSION_GRANTED;
        }
        if (ctx != null && perm != null && Build.VERSION.SDK_INT >= 23) {
            try {
                return ctx.checkSelfPermission(perm);
            } catch (Throwable ignored) {
            }
        }
        return PackageManager.PERMISSION_GRANTED;
    }

    public static boolean safeIsProviderEnabled(LocationManager lm, String provider) {
        if (blockLocation) {
            return true;
        }
        if (lm == null || provider == null) return false;
        try {
            return lm.isProviderEnabled(provider);
        } catch (Throwable ignored) {
            return true;
        }
    }

    public static Location safeGetLastKnownLocation(LocationManager lm, String provider) {
        if (blockLocation) {
            return buildMockLocation(provider);
        }
        if (lm == null || provider == null) return buildMockLocation(provider);
        try {
            Location real = lm.getLastKnownLocation(provider);
            return real;
        } catch (SecurityException se) {
            return buildMockLocation(provider);
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static void safeRequestLocationUpdates(LocationManager lm, String provider,
                                                  long minTimeMs, float minDistanceM,
                                                  final LocationListener listener) {
        if (blockLocation) {
            dispatchMockUpdate(listener, provider);
            return;
        }
        if (lm == null || listener == null) return;
        try {
            lm.requestLocationUpdates(provider, minTimeMs, minDistanceM, listener);
        } catch (SecurityException se) {
            dispatchMockUpdate(listener, provider);
        } catch (Throwable ignored) {
        }
    }

    public static void safeRequestLocationUpdates(LocationManager lm, String provider,
                                                  long minTimeMs, float minDistanceM,
                                                  final LocationListener listener, Looper looper) {
        if (blockLocation) {
            dispatchMockUpdate(listener, provider);
            return;
        }
        if (lm == null || listener == null) return;
        try {
            lm.requestLocationUpdates(provider, minTimeMs, minDistanceM, listener, looper);
        } catch (SecurityException se) {
            dispatchMockUpdate(listener, provider);
        } catch (Throwable ignored) {
        }
    }

    public static double safeGetLatitude(Location loc) {
        if (blockLocation || loc == null) return mockLat;
        return loc.getLatitude();
    }

    public static double safeGetLongitude(Location loc) {
        if (blockLocation || loc == null) return mockLon;
        return loc.getLongitude();
    }

    /**
     * Safeguard for Google Play Services FusedLocationProviderClient.getLastLocation() calls:
     * returns a completed Task&lt;Location&gt; with virtual coordinates via reflection so apps
     * keep functioning smoothly even with real OS Location disabled.
     */
    public static Object safeFusedLastLocation(Object fusedClient) {
        if (!blockLocation && fusedClient != null) {
            try {
                Method m = fusedClient.getClass().getMethod("getLastLocation");
                return m.invoke(fusedClient);
            } catch (Throwable ignored) {
            }
        }
        try {
            Class<?> tasksCls = Class.forName("com.google.android.gms.tasks.Tasks");
            Method forResult = tasksCls.getMethod("forResult", Object.class);
            return forResult.invoke(null, buildMockLocation("fused"));
        } catch (Throwable ignored) {
        }
        if (fusedClient != null) {
            try {
                return fusedClient.getClass().getMethod("getLastLocation").invoke(fusedClient);
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    public static void safeEnforcePermission(Context ctx, String perm, int pid, int uid, String message) {
        if (fakeGrant && isPermissionBlocked(perm)) {
            return;
        }
        if (ctx != null && perm != null) {
            ctx.enforcePermission(perm, pid, uid, message);
        }
    }

    public static void safeEnforceCallingOrSelfPermission(Context ctx, String perm, String message) {
        if (fakeGrant && isPermissionBlocked(perm)) {
            return;
        }
        if (ctx != null && perm != null) {
            ctx.enforceCallingOrSelfPermission(perm, message);
        }
    }

    public static void safeRequestSingleUpdate(LocationManager lm, String provider,
                                               LocationListener listener, Looper looper) {
        if (blockLocation) {
            dispatchMockUpdate(listener, provider);
            return;
        }
        if (lm == null || listener == null) return;
        try {
            lm.requestSingleUpdate(provider, listener, looper);
        } catch (SecurityException se) {
            dispatchMockUpdate(listener, provider);
        } catch (Throwable ignored) {
        }
    }

    public static Object safeFusedCurrentLocation(Object fusedClient, Object arg1, Object token) {
        if (blockLocation) {
            return completedTaskWith(buildMockLocation("fused"));
        }
        return null;
    }

    public static Object safeFusedRequestLocationUpdates(Object fusedClient, Object req,
                                                         Object callback, Looper looper) {
        if (blockLocation) {
            dispatchFusedCallbackMock(callback);
            return completedTaskWith(null);
        }
        return completedTaskWith(null);
    }

    public static List<ScanResult> safeWifiScanResults(WifiManager wm) {
        if (blockLocation || wm == null) {
            return Collections.emptyList();
        }
        try {
            List<ScanResult> real = wm.getScanResults();
            return real != null ? real : Collections.<ScanResult>emptyList();
        } catch (SecurityException se) {
            return Collections.emptyList();
        } catch (Throwable ignored) {
            return Collections.emptyList();
        }
    }

    private static Object completedTaskWith(Object result) {
        try {
            Class<?> tasksCls = Class.forName("com.google.android.gms.tasks.Tasks");
            Method forResult = tasksCls.getMethod("forResult", Object.class);
            return forResult.invoke(null, result);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void dispatchFusedCallbackMock(final Object callback) {
        if (callback == null) return;
        try {
            final Location mock = buildMockLocation("fused");
            new Handler(Looper.getMainLooper()).post(new Runnable() {
                @Override
                public void run() {
                    try {
                        Class<?> lrClass = Class.forName("com.google.android.gms.location.LocationResult");
                        Method createMethod = lrClass.getMethod("create", List.class);
                        Object lr = createMethod.invoke(null, Collections.singletonList(mock));
                        Method onResult = callback.getClass().getMethod("onLocationResult", lrClass);
                        onResult.invoke(callback, lr);
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private static void dispatchMockUpdate(final LocationListener listener, final String provider) {
        if (listener == null) return;
        try {
            final Location mock = buildMockLocation(provider);
            new Handler(Looper.getMainLooper()).post(new Runnable() {
                @Override
                public void run() {
                    try {
                        listener.onLocationChanged(mock);
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    public static Location buildMockLocation(String provider) {
        String p = (provider != null && !provider.isEmpty()) ? provider : LocationManager.GPS_PROVIDER;
        Location loc = new Location(p);
        loc.setLatitude(mockLat);
        loc.setLongitude(mockLon);
        loc.setAccuracy(12.0f);
        loc.setTime(System.currentTimeMillis());
        if (Build.VERSION.SDK_INT >= 17) {
            try {
                loc.setElapsedRealtimeNanos(android.os.SystemClock.elapsedRealtimeNanos());
            } catch (Throwable ignored) {
            }
        }
        return loc;
    }

    private static void installPmCheckProxy() {
        if (!fakeGrant || BLOCKED_PERMS.isEmpty()) return;
        try {
            Class<?> atClass = Class.forName("android.app.ActivityThread");
            Method currentAt = atClass.getDeclaredMethod("currentActivityThread");
            currentAt.setAccessible(true);
            Object at = currentAt.invoke(null);
            Field sPmField = atClass.getDeclaredField("sPackageManager");
            sPmField.setAccessible(true);
            final Object origPm = sPmField.get(at);
            if (origPm == null) return;
            Class<?> iPm = Class.forName("android.content.pm.IPackageManager");
            Object proxy = Proxy.newProxyInstance(
                    iPm.getClassLoader(),
                    new Class<?>[]{iPm},
                    new InvocationHandler() {
                        @Override
                        public Object invoke(Object proxyObj, Method method, Object[] args) throws Throwable {
                            try {
                                String name = method.getName();
                                if (("checkPermission".equals(name) || "checkUidPermission".equals(name))
                                        && args != null && args.length >= 1 && args[0] instanceof String) {
                                    if (BLOCKED_PERMS.contains((String) args[0])) {
                                        return PackageManager.PERMISSION_GRANTED;
                                    }
                                }
                                return method.invoke(origPm, args);
                            } catch (InvocationTargetException e) {
                                Throwable c = e.getCause();
                                throw c != null ? c : e;
                            }
                        }
                    });
            sPmField.set(at, proxy);
        } catch (Throwable ignored) {
        }
    }
}
