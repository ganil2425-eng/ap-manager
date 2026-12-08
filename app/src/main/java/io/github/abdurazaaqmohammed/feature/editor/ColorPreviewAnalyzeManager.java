package io.github.abdurazaaqmohammed.feature.editor;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;

import io.github.rosemoe.sora.lang.analysis.AnalyzeManager;
import io.github.rosemoe.sora.lang.analysis.StyleReceiver;
import io.github.rosemoe.sora.lang.styling.Span;
import io.github.rosemoe.sora.lang.styling.SpanFactory;
import io.github.rosemoe.sora.lang.styling.Spans;
import io.github.rosemoe.sora.lang.styling.Styles;
import io.github.rosemoe.sora.lang.styling.TextStyle;
import io.github.rosemoe.sora.lang.styling.color.ConstColor;
import io.github.rosemoe.sora.lang.styling.line.LineAnchorStyle;
import io.github.rosemoe.sora.lang.styling.line.LineBackground;
import io.github.rosemoe.sora.lang.styling.line.LineStyles;
import io.github.rosemoe.sora.text.CharPosition;
import io.github.rosemoe.sora.text.Content;
import io.github.rosemoe.sora.text.ContentReference;
import io.github.rosemoe.sora.widget.CodeEditor;
import io.github.rosemoe.sora.widget.schemes.EditorColorScheme;

/**
 * An AnalyzeManager decorator that intercepts Styles emitted by the underlying language analyzer
 * and decorates Hex color codes (#RGB, #ARGB, #RRGGBB, #AARRGGBB) with color preview backgrounds
 * and high-contrast foreground text.
 * Uses dynamic Proxy for StyleReceiver to remain fully compatible across sora-editor versions.
 */
public class ColorPreviewAnalyzeManager implements AnalyzeManager {

    private static final int SMALI_METHOD_BG_AMOLED = 0xFF2C181C;
    private static final int SMALI_METHOD_BG_LIGHT = 0xFFFFEDED;
    private static final int MAX_COLOR_SCAN_LINE_LENGTH = 8192;

    private final AnalyzeManager delegate;
    private final CodeEditor editor;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicBoolean schemeSyncScheduled = new AtomicBoolean(false);
    private volatile ContentReference textReference;
    private volatile boolean highlightSmaliMethods;
    private volatile boolean destroyed;
    private volatile EditorColorScheme lastSyncedScheme;
    private volatile int lastSyncedVersion = -1;

    public ColorPreviewAnalyzeManager(@NonNull AnalyzeManager delegate, @Nullable CodeEditor editor) {
        this.delegate = delegate;
        this.editor = editor;
    }

    public void setHighlightSmaliMethods(boolean highlightSmaliMethods) {
        this.highlightSmaliMethods = highlightSmaliMethods;
    }

    @Override
    public void setReceiver(@Nullable StyleReceiver receiver) {
        if (receiver == null) {
            delegate.setReceiver(null);
            return;
        }

        StyleReceiver proxy = (StyleReceiver) Proxy.newProxyInstance(
                receiver.getClass().getClassLoader(),
                new Class<?>[]{StyleReceiver.class},
                new InvocationHandler() {
                    @Override
                    public Object invoke(Object proxyObj, Method method, Object[] args) throws Throwable {
                        String name = method.getName();
                        if (!destroyed && args != null) {
                            // Intercept setStyles / updateStyles calls to modify Styles
                            for (Object arg : args) {
                                if (arg instanceof Styles) {
                                    applyColorHighlights((Styles) arg);
                                }
                            }
                            // Replace sourceManager parameter if passed
                            for (int i = 0; i < args.length; i++) {
                                if (args[i] instanceof AnalyzeManager) {
                                    args[i] = ColorPreviewAnalyzeManager.this;
                                }
                            }
                        }
                        if (destroyed) {
                            return null;
                        }
                        try {
                            return method.invoke(receiver, args);
                        } catch (InvocationTargetException e) {
                            Throwable cause = e.getCause();
                            if (cause != null) throw cause;
                            throw e;
                        }
                    }
                }
        );

        delegate.setReceiver(proxy);
    }

    @Override
    public void reset(@NonNull ContentReference content, @NonNull Bundle extraArguments) {
        this.textReference = content;
        delegate.reset(content, extraArguments);
    }

    @Override
    public void insert(@NonNull CharPosition start, @NonNull CharPosition end, @NonNull CharSequence insertedContent) {
        delegate.insert(start, end, insertedContent);
    }

    @Override
    public void delete(@NonNull CharPosition start, @NonNull CharPosition end, @NonNull CharSequence deletedContent) {
        delegate.delete(start, end, deletedContent);
    }

    @Override
    public void rerun() {
        delegate.rerun();
    }

    @Override
    public void destroy() {
        destroyed = true;
        mainHandler.removeCallbacksAndMessages(null);
        delegate.destroy();
        this.textReference = null;
    }

    private void scheduleSchemeSyncIfNeeded(@Nullable EditorColorScheme scheme) {
        if (destroyed || editor == null || scheme == null) return;
        int currentVersion = ColorPreviewHelper.getRegistryVersion();
        if (scheme == lastSyncedScheme && currentVersion == lastSyncedVersion) return;
        if (schemeSyncScheduled.compareAndSet(false, true)) {
            mainHandler.post(() -> {
                schemeSyncScheduled.set(false);
                if (destroyed) return;
                EditorColorScheme currentScheme = editor.getColorScheme();
                if (currentScheme != null) {
                    ColorPreviewHelper.syncScheme(currentScheme);
                    lastSyncedScheme = currentScheme;
                    lastSyncedVersion = ColorPreviewHelper.getRegistryVersion();
                    editor.invalidate();
                }
            });
        }
    }

    private void applyColorHighlights(@Nullable Styles styles) {
        if (destroyed || styles == null || styles.spans == null) return;
        ContentReference ref = textReference;
        if (ref == null) return;
        Content content = ref.getReference();
        if (content == null) return;

        EditorColorScheme scheme = editor != null ? editor.getColorScheme() : null;

        if (highlightSmaliMethods) {
            applySmaliMethodHighlights(styles, content, scheme);
        }

        Spans spans = styles.spans;
        if (!spans.supportsModify()) return;
        Spans.Modifier modifier = spans.modify();
        Spans.Reader reader = spans.read();

        boolean usedColorPreview = false;
        int lineCount = Math.min(content.getLineCount(), spans.getLineCount());
        for (int lineIdx = 0; lineIdx < lineCount; lineIdx++) {
            if (destroyed) return;
            CharSequence lineSeq;
            try {
                if (lineIdx >= content.getLineCount() || lineIdx >= spans.getLineCount()) break;
                lineSeq = content.getLine(lineIdx);
            } catch (IndexOutOfBoundsException ignored) {
                break;
            }
            if (lineSeq == null || lineSeq.length() == 0 || lineSeq.length() > MAX_COLOR_SCAN_LINE_LENGTH) continue;
            String lineStr = lineSeq.toString();

            Matcher matcher = ColorPreviewHelper.getHexColorPattern().matcher(lineStr);
            if (!matcher.find()) continue;

            List<Span> originalSpans;
            try {
                originalSpans = reader.getSpansOnLine(lineIdx);
            } catch (IndexOutOfBoundsException ignored) {
                break;
            }
            if (originalSpans == null || originalSpans.isEmpty()) continue;

            List<Span> decoratedSpans = decorateLineSpans(lineStr, originalSpans);
            if (decoratedSpans != null) {
                usedColorPreview = true;
                try {
                    if (lineIdx < spans.getLineCount()) {
                        modifier.setSpansOnLine(lineIdx, decoratedSpans);
                    }
                } catch (IndexOutOfBoundsException ignored) {
                    break;
                }
            }
        }

        if (usedColorPreview) {
            scheduleSchemeSyncIfNeeded(scheme);
        }
    }

    private List<Span> decorateLineSpans(String lineStr, List<Span> originalSpans) {
        class ColorRegion {
            int start;
            int end;
            int parsedColor;
        }

        List<ColorRegion> regions = new ArrayList<>();
        Matcher matcher = ColorPreviewHelper.getHexColorPattern().matcher(lineStr);
        while (matcher.find()) {
            String hex = matcher.group();
            Integer parsed = ColorPreviewHelper.parseHexColor(hex);
            if (parsed != null) {
                ColorRegion r = new ColorRegion();
                r.start = matcher.start();
                r.end = matcher.end();
                r.parsedColor = parsed;
                regions.add(r);
            }
        }

        if (regions.isEmpty()) return null;

        List<Span> result = new ArrayList<>();
        for (Span s : originalSpans) {
            result.add(s.copy());
        }
        Collections.sort(result, Comparator.comparingInt(Span::getColumn));

        for (ColorRegion cr : regions) {
            int bgId = ColorPreviewHelper.getOrCreateColorId(cr.parsedColor);
            int fgId = ColorPreviewHelper.getContrastTextColorId(cr.parsedColor);
            long colorStyle = TextStyle.makeStyle(fgId, bgId, true, false, false);

            long styleAfter = EditorColorScheme.TEXT_NORMAL;
            for (Span s : result) {
                if (s.getColumn() <= cr.end) {
                    styleAfter = s.getStyle();
                } else {
                    break;
                }
            }

            List<Span> updated = new ArrayList<>();
            for (Span s : result) {
                if (s.getColumn() > cr.start && s.getColumn() < cr.end) {
                    continue;
                }
                if (s.getColumn() == cr.start) {
                    s.setStyle(colorStyle);
                    updated.add(s);
                    continue;
                }
                updated.add(s);
            }
            result = updated;

            boolean hasStart = false;
            for (Span s : result) {
                if (s.getColumn() == cr.start) {
                    hasStart = true;
                    break;
                }
            }
            if (!hasStart) {
                result.add(SpanFactory.obtain(cr.start, colorStyle));
            }

            if (cr.end < lineStr.length()) {
                boolean hasEnd = false;
                for (Span s : result) {
                    if (s.getColumn() == cr.end) {
                        hasEnd = true;
                        break;
                    }
                }
                if (!hasEnd) {
                    result.add(SpanFactory.obtain(cr.end, styleAfter));
                }
            }
        }

        Collections.sort(result, Comparator.comparingInt(Span::getColumn));
        return result;
    }

    private static void applySmaliMethodHighlights(@NonNull Styles styles, @NonNull Content content, @Nullable EditorColorScheme scheme) {
        if (styles.lineStyles != null && !styles.lineStyles.isEmpty()) {
            for (LineStyles ls : styles.lineStyles) {
                ls.eraseStyle(LineBackground.class);
            }
            styles.lineStyles.removeIf(ls -> ls.getElementCount() == 0);
        }
        ConstColor bgColor = new ConstColor(computeSmaliMethodBgColor(scheme));
        int lineCount = content.getLineCount();
        for (int line = 0; line < lineCount; line++) {
            if (destroyed) return;
            try {
                if (line >= content.getLineCount()) break;
                if (startsWithMethodDirective(content.getLine(line))) {
                    styles.addLineStyle(new LineBackground(line, bgColor));
                }
            } catch (IndexOutOfBoundsException ignored) {
                break;
            }
        }
    }

    private static boolean startsWithMethodDirective(@Nullable CharSequence line) {
        if (line == null) return false;
        int len = line.length();
        int i = 0;
        while (i < len && Character.isWhitespace(line.charAt(i))) {
            i++;
        }
        final String prefix = ".method ";
        if (i + prefix.length() > len) return false;
        for (int j = 0; j < prefix.length(); j++) {
            if (line.charAt(i + j) != prefix.charAt(j)) return false;
        }
        return true;
    }

    private static int computeSmaliMethodBgColor(@Nullable EditorColorScheme scheme) {
        if (scheme == null) return SMALI_METHOD_BG_AMOLED;
        int bg;
        try {
            bg = scheme.getColor(EditorColorScheme.WHOLE_BACKGROUND);
        } catch (Exception ignored) {
            return scheme.isDark() ? SMALI_METHOD_BG_AMOLED : SMALI_METHOD_BG_LIGHT;
        }
        int r = (bg >> 16) & 0xFF;
        int g = (bg >> 8) & 0xFF;
        int b = bg & 0xFF;
        double luminance = 0.299 * r + 0.587 * g + 0.114 * b;
        if (luminance >= 128.0) {
            return SMALI_METHOD_BG_LIGHT;
        }
        // Shift neutral dark backgrounds toward MT Manager's burgundy tint
        // (#2B2B2B -> #443034) while keeping AMOLED (#000000 -> #2C181C) subtle.
        int outR = Math.min(255, (int) Math.round(r * 0.56 + 44));
        int outG = Math.min(255, (int) Math.round(g * 0.56 + 24));
        int outB = Math.min(255, (int) Math.round(b * 0.56 + 28));
        return 0xFF000000 | (outR << 16) | (outG << 8) | outB;
    }
}
