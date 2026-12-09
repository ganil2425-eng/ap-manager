package mpmanager.privguard;

import android.content.ComponentName;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.net.Uri;

/**
 * Early-init ContentProvider injected into permission-guarded APKs to activate
 * {@link PrivGuardHook} before {@code Application.onCreate()}.
 */
public final class PrivGuardProvider extends ContentProvider {

    public static final String META_BLOCKED_PERMS = "mpmanager.privguard.blocked_perms";
    public static final String META_FAKE_GRANT = "mpmanager.privguard.fake_grant";
    public static final String META_MOCK_LAT = "mpmanager.privguard.mock_lat";
    public static final String META_MOCK_LON = "mpmanager.privguard.mock_lon";

    @Override
    public boolean onCreate() {
        Context ctx = getContext();
        if (ctx != null) {
            try {
                PackageManager pm = ctx.getPackageManager();
                ProviderInfo pi = pm.getProviderInfo(
                        new ComponentName(ctx, PrivGuardProvider.class),
                        PackageManager.GET_META_DATA);
                if (pi != null && pi.metaData != null) {
                    String blocked = pi.metaData.getString(META_BLOCKED_PERMS, "");
                    boolean fakeGrant = pi.metaData.getBoolean(META_FAKE_GRANT, true);
                    double lat = parseDoubleSafe(pi.metaData.getString(META_MOCK_LAT, "0.0"), 0.0d);
                    double lon = parseDoubleSafe(pi.metaData.getString(META_MOCK_LON, "0.0"), 0.0d);
                    PrivGuardHook.install(blocked, fakeGrant, lat, lon);
                }
            } catch (Throwable ignored) {
            }
        }
        return true;
    }

    private static double parseDoubleSafe(String s, double def) {
        try {
            return s == null ? def : Double.parseDouble(s.trim());
        } catch (Throwable ignored) {
            return def;
        }
    }

    @Override public Cursor query(Uri u, String[] p, String s, String[] sa, String so) { return null; }
    @Override public String getType(Uri u) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int delete(Uri u, String s, String[] sa) { return 0; }
    @Override public int update(Uri u, ContentValues v, String s, String[] sa) { return 0; }
}
