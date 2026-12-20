package io.github.ap_manager.ui.common.theme;

import android.app.Activity;

import androidx.appcompat.app.AppCompatDelegate;

import com.apmanager.app.R;

/**
 * Bundled themes backed by styles.xml. Keeps theme choice out of
 * AndroidManifest hardcodes; manifest keeps one default, BaseActivity
 * overrides it per user selection.
 */
public final class BuiltInThemes {

    public static final String SYSTEM_DEFAULT_ID = "system_default";
    public static final String LIGHT_ID = "myapp_light";
    public static final String DARK_ID = "myapp_dark";
    public static final String BLACK_ID = "myapp_black";
    public static final String MT_SLATE_ID = "mt_slate";
    public static final String MT_LIGHT_ID = "mt_light";

    private BuiltInThemes() {
    }

    public static void registerAll() {
        // Simplified to crisp AP Manager Dark, Grey, and Black themes (all IDs kept for safe migration).
        ThemeRegistry.register(new Simple(DARK_ID, "Dark",
                R.style.Theme_MyApp_Dark, AppCompatDelegate.MODE_NIGHT_YES));
        ThemeRegistry.register(new Simple(MT_SLATE_ID, "Grey",
                R.style.Theme_MyApp_MTSlate, AppCompatDelegate.MODE_NIGHT_YES));
        ThemeRegistry.register(new Simple(BLACK_ID, "Black",
                R.style.Theme_MyApp_Black, AppCompatDelegate.MODE_NIGHT_YES));
        ThemeRegistry.register(new Simple(SYSTEM_DEFAULT_ID, "Dark",
                R.style.Theme_MyApp_Dark, AppCompatDelegate.MODE_NIGHT_YES));
        ThemeRegistry.register(new Simple(LIGHT_ID, "Dark",
                R.style.Theme_MyApp_Dark, AppCompatDelegate.MODE_NIGHT_YES));
        ThemeRegistry.register(new Simple(MT_LIGHT_ID, "Dark",
                R.style.Theme_MyApp_Dark, AppCompatDelegate.MODE_NIGHT_YES));
    }

    private static final class Simple implements ThemePlugin {
        private final String id;
        private final String name;
        private final int style;
        private final int mode;

        Simple(String id, String name, int style, int mode) {
            this.id = id;
            this.name = name;
            this.style = style;
            this.mode = mode;
        }

        @Override public String id() { return id; }
        @Override public String displayName() { return name; }
        @Override public int styleRes() { return style; }
        @Override public int nightMode() { return mode; }
        @Override public void apply(Activity activity) { }
    }
}
