package io.github.abdurazaaqmohammed.mcp;


import io.github.abdurazaaqmohammed.data.prefs.UiPrefs;


import android.content.Context;
import android.content.SharedPreferences;
import android.text.TextUtils;

import androidx.preference.PreferenceManager;

import java.io.File;
import java.security.SecureRandom;


/** Preferences for the MCP service (port, home folder, auth token, path rules). */
public final class McpPrefs {

    public static final int DEFAULT_PORT = 8787;

    private McpPrefs() {
    }

    private static SharedPreferences prefs(Context context) {
        return PreferenceManager.getDefaultSharedPreferences(context);
    }

    public static int getPort(Context context) {
        return prefs(context).getInt("mcp_port", DEFAULT_PORT);
    }

    public static void setPort(Context context, int port) {
        prefs(context).edit().putInt("mcp_port", port).apply();
    }

    /** Home folder: base for relative paths and default output location (MT-style). */
    public static File getHome(Context context) {
        String saved = prefs(context).getString("mcp_home", null);
        return TextUtils.isEmpty(saved) ? new File(UiPrefs.appPathDir(context, UiPrefs.defaultAppDir()), "mcp") : new File(saved);
    }

    public static void setHome(Context context, String path) {
        prefs(context).edit().putString("mcp_home", path).apply();
    }

    public static boolean authEnabled(Context context) {
        return prefs(context).getBoolean("mcp_auth_enabled", false);
    }

    public static void setAuthEnabled(Context context, boolean enabled) {
        prefs(context).edit().putBoolean("mcp_auth_enabled", enabled).apply();
    }

    /** Bind to all interfaces (0.0.0.0) only when explicitly enabled; default is 127.0.0.1 loopback. */
    public static boolean allowLan(Context context) {
        return prefs(context).getBoolean("mcp_allow_lan", false);
    }

    public static void setAllowLan(Context context, boolean allow) {
        prefs(context).edit().putBoolean("mcp_allow_lan", allow).apply();
    }

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static String generateToken() {
        byte[] bytes = new byte[24];
        SECURE_RANDOM.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    public static String getToken(Context context) {
        String token = prefs(context).getString("mcp_token", null);
        if (token == null || token.isEmpty()) {
            token = generateToken();
            prefs(context).edit().putString("mcp_token", token).apply();
        }
        return token;
    }

    public static void regenerateToken(Context context) {
        prefs(context).edit().putString("mcp_token", generateToken()).apply();
    }

    /** Ordered path rules, first match wins. Serialized as a JSON array of {path, mode}. */
    public static String getRulesJson(Context context) {
        return prefs(context).getString("mcp_rules", "[]");
    }

    public static void setRulesJson(Context context, String json) {
        prefs(context).edit().putString("mcp_rules", json).apply();
    }
}
