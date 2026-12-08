package io.github.abdurazaaqmohammed.feature.editor;

import android.os.Looper;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import io.github.rosemoe.sora.widget.schemes.EditorColorScheme;

/**
 * Helper to detect Hex color strings in code lines, allocate dynamic Color IDs
 * in Sora Editor's ColorScheme, and determine high-contrast foreground colors.
 */
public class ColorPreviewHelper {

    // Matches #RGB, #ARGB, #RRGGBB, #AARRGGBB with word boundary / quotes / brackets
    // Examples: "#ffffff", "#008577", "#ff000000", "#FFF"
    private static final Pattern HEX_COLOR_PATTERN = Pattern.compile(
            "(?<=[\"'=,:\\s(]|^)#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})(?=[\"';,>)\\s]|$)"
    );

    // Reserve dynamic color IDs starting from 10000 to avoid conflicting with TextMate/Editor built-ins
    private static final int BASE_COLOR_ID = 10000;
    private static final int MAX_COLOR_ID = 260000; // Well below 19-bit limit (524287)
    private static final AtomicInteger nextColorId = new AtomicInteger(BASE_COLOR_ID);
    private static final AtomicInteger registryVersion = new AtomicInteger(0);
    private static final Object ALLOC_LOCK = new Object();

    private static final Map<Integer, Integer> colorToIdMap = new ConcurrentHashMap<>();
    private static final Map<Integer, Integer> idToColorMap = new ConcurrentHashMap<>();

    public static final int COLOR_ID_TEXT_WHITE = 9998;
    public static final int COLOR_ID_TEXT_BLACK = 9999;

    public static void initPredefinedColors(EditorColorScheme scheme) {
        if (scheme == null) return;
        if (Looper.myLooper() != Looper.getMainLooper()) return;
        if (scheme.getColor(COLOR_ID_TEXT_WHITE) != 0xFFFFFFFF) {
            scheme.setColor(COLOR_ID_TEXT_WHITE, 0xFFFFFFFF);
        }
        if (scheme.getColor(COLOR_ID_TEXT_BLACK) != 0xFF000000) {
            scheme.setColor(COLOR_ID_TEXT_BLACK, 0xFF000000);
        }
    }

    public static int getRegistryVersion() {
        return registryVersion.get();
    }

    public static Pattern getHexColorPattern() {
        return HEX_COLOR_PATTERN;
    }

    /**
     * Parses hex color string like "#ffffff" or "#fff" or "#ff008577"
     * Returns parsed ARGB color int, or null if invalid.
     */
    public static Integer parseHexColor(String hex) {
        if (hex == null || !hex.startsWith("#")) return null;
        try {
            String raw = hex.substring(1);
            if (raw.length() == 3) {
                // #RGB -> #RRGGBB
                char r = raw.charAt(0);
                char g = raw.charAt(1);
                char b = raw.charAt(2);
                raw = "" + r + r + g + g + b + b;
                return 0xFF000000 | (int) Long.parseLong(raw, 16);
            } else if (raw.length() == 4) {
                // #ARGB -> #AARRGGBB
                char a = raw.charAt(0);
                char r = raw.charAt(1);
                char g = raw.charAt(2);
                char b = raw.charAt(3);
                raw = "" + a + a + r + r + g + g + b + b;
                return (int) Long.parseLong(raw, 16);
            } else if (raw.length() == 6) {
                // #RRGGBB
                return 0xFF000000 | (int) Long.parseLong(raw, 16);
            } else if (raw.length() == 8) {
                // #AARRGGBB
                return (int) Long.parseLong(raw, 16);
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /**
     * Thread-safe allocation or retrieval of a dynamic color ID without touching EditorColorScheme.
     */
    public static int getOrCreateColorId(int color) {
        Integer existingId = colorToIdMap.get(color);
        if (existingId != null) {
            return existingId;
        }
        synchronized (ALLOC_LOCK) {
            existingId = colorToIdMap.get(color);
            if (existingId != null) {
                return existingId;
            }
            int newId = nextColorId.getAndIncrement();
            if (newId > MAX_COLOR_ID) {
                nextColorId.set(BASE_COLOR_ID + 1);
                newId = BASE_COLOR_ID;
            }
            Integer previousColor = idToColorMap.put(newId, color);
            if (previousColor != null && previousColor != color) {
                colorToIdMap.remove(previousColor, newId);
            }
            colorToIdMap.put(color, newId);
            registryVersion.incrementAndGet();
            return newId;
        }
    }

    /**
     * Allocates or retrieves an existing color ID for the given parsed color,
     * registering it on the EditorColorScheme only when called on the main thread.
     */
    public static int getOrCreateColorId(int color, EditorColorScheme scheme) {
        int id = getOrCreateColorId(color);
        if (scheme != null && Looper.myLooper() == Looper.getMainLooper() && scheme.getColor(id) != color) {
            scheme.setColor(id, color);
        }
        return id;
    }

    /**
     * Determine whether white text or black text is better readable over this background.
     */
    public static int getContrastTextColorId(int backgroundColor) {
        int r = (backgroundColor >> 16) & 0xFF;
        int g = (backgroundColor >> 8) & 0xFF;
        int b = backgroundColor & 0xFF;
        // Standard luminance calculation
        double luminance = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0;
        return luminance < 0.55 ? COLOR_ID_TEXT_WHITE : COLOR_ID_TEXT_BLACK;
    }

    /**
     * Synchronize all registered dynamic color IDs into a newly set EditorColorScheme.
     * Must be invoked on the main thread; skips entries already matching to avoid redundant redraws.
     */
    public static void syncScheme(EditorColorScheme scheme) {
        if (scheme == null || Looper.myLooper() != Looper.getMainLooper()) return;
        initPredefinedColors(scheme);
        for (Map.Entry<Integer, Integer> entry : idToColorMap.entrySet()) {
            int key = entry.getKey();
            int value = entry.getValue();
            if (scheme.getColor(key) != value) {
                scheme.setColor(key, value);
            }
        }
    }
}
