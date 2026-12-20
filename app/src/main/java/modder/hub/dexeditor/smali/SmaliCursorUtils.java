/*
* Dex-Editor-Android an Advanced Dex Editor for Android 
* Copyright 2024-25, developer-krushna
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are
* met:
*
*     * Redistributions of source code must retain the above copyright
* notice, this list of conditions and the following disclaimer.
*     * Redistributions in binary form must reproduce the above
* copyright notice, this list of conditions and the following disclaimer
* in the documentation and/or other materials provided with the
* distribution.
*     * Neither the name of developer-krushna nor the names of its
* contributors may be used to endorse or promote products derived from
* this software without specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
* "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
* LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
* A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
* OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
* SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
* LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
* DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
* THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
* (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.


*     Please contact Krushna by email mt.modder.hub@gmail.com if you need
*     additional information or have any questions
*/

package modder.hub.dexeditor.smali;

import android.annotation.SuppressLint;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import io.github.rosemoe.sora.text.Content;

public class SmaliCursorUtils {
    // Author @developer-krushna
    // Optimized by Assistant to avoid expensive string splitting and fix crashes

    // Comprehensive patterns for labels and jumps
    private static final Pattern[] LABEL_PATTERNS = {
        Pattern.compile("^\\s*:([\\w.]+)"),                                    // Label declarations: :label_name
        Pattern.compile("(?:if-|goto|packed-switch|sparse-switch|fill-array-data|catch|catchall).*?:([\\w.]+)"), // Jumps/Catches/Data
        Pattern.compile("\\.try_(?:start|end)_([\\w.]+)"),                      // Try block boundaries
        Pattern.compile("0x[0-9a-f]+\\s*->\\s*:([\\w.]+)"),                     // Switch data targets
        Pattern.compile("\\.param\\s+.*?\\s*:([\\w.]+)")                       // Parameters with labels
    };

    public static class MethodInfo {
        public int startLine = -1;
        public int endLine = -1;
        public String name;
        public String signature;

        public String getDisplayName() {
            if (name == null) return null;
            return String.format(Locale.US, "[%d-%d] : %s", startLine + 1, endLine + 1, name);
        }
    }

    private static CharSequence cachedTextRef;
    private static int cachedLine = -1;
    private static int cachedLength = -1;
    private static MethodInfo cachedResult;

    // Cache for the "cursor is not inside any method" result (header/field
    // regions, gaps between methods, or a malformed file). The original cache
    // above never reused a null result even for a dead-on repeat call, so a
    // cursor sitting in e.g. a large .field block re-scanned from the cursor
    // all the way to the start of the file (and often to EOF) on every single
    // keystroke. These bounds are exclusive: the gap is known to be free of
    // any ".method"/".end method" line strictly between them, so as long as
    // the cursor stays inside it and its two boundary lines (when real, not
    // start/end of file) still read as expected, the null result can be
    // reused without rescanning. Integer.MIN_VALUE/MAX_VALUE sentinels make
    // the range empty (never matches) when no such gap is safely cacheable.
    private static int cachedGapLowerLine = Integer.MAX_VALUE;
    private static int cachedGapUpperLine = Integer.MIN_VALUE;
    private static int cachedGapLineCount = -1;

    private static boolean isCacheHit(CharSequence text, int cursorLine) {
        return cachedTextRef == text && cachedLine == cursorLine && cachedLength == text.length() && cachedResult != null;
    }

    /** Caches a "no enclosing method" result together with the gap it's valid across. */
    private static MethodInfo cacheGapNull(CharSequence text, int cursorLine, int lineCount, int gapLower, int gapUpper) {
        cachedTextRef = text;
        cachedLine = cursorLine;
        cachedLength = text.length();
        cachedResult = null;
        cachedGapLowerLine = gapLower;
        cachedGapUpperLine = gapUpper;
        cachedGapLineCount = lineCount;
        return null;
    }

    /** Caches a "no enclosing method" result that isn't safe to reuse across other cursor lines. */
    private static MethodInfo cacheUncacheableNull(CharSequence text, int cursorLine) {
        cachedTextRef = text;
        cachedLine = cursorLine;
        cachedLength = text.length();
        cachedResult = null;
        cachedGapLowerLine = Integer.MAX_VALUE;
        cachedGapUpperLine = Integer.MIN_VALUE;
        cachedGapLineCount = -1;
        return null;
    }

    /** Scans forward for the next ".method " line, or returns lineCount if there isn't one. */
    private static int findNextMethodLine(CharSequence text, int fromLineInclusive, int lineCount) {
        for (int k = Math.max(0, fromLineInclusive); k < lineCount; k++) {
            String l = getLine(text, k);
            if (l == null) break;
            if (l.trim().startsWith(".method ")) return k;
        }
        return lineCount;
    }

    public static String getCurrentMethodOrFieldName(CharSequence text, int cursorLine) {
        MethodInfo method = getMethodInfo(text, cursorLine);
        if (method != null && method.name != null) {
            return method.getDisplayName() + "()";
        }
        
        // Then check fields
        return getCurrentFieldName(text, cursorLine);
    }

    public static MethodInfo getMethodInfo(CharSequence text, int cursorLine) {
        if (isCacheHit(text, cursorLine)) {
            return cachedResult;
        }
        int lineCount = getLineCount(text);
        if (cursorLine < 0 || cursorLine >= lineCount) {
            cachedTextRef = text;
            cachedLine = cursorLine;
            cachedLength = text.length();
            cachedResult = null;
            return null;
        }

        // Fast path: the cache above only hits when nothing at all changed, so
        // every keystroke (which changes text.length()) used to fall through to
        // the full upward+downward scan below, which is O(file size) whenever
        // the cursor sits outside a small method (header/fields region, or a
        // malformed file missing ".end method") - that's what made typing in
        // large smali files lag. Typing inside a method body never changes
        // which method the cursor is in, so reuse the previous result as long
        // as the cursor is still inside its line range and its two boundary
        // lines still read as ".method"/".end method" (cheap: two line reads,
        // vs. a scan of the whole file). Falls through to the full, always-
        // correct scan whenever that quick check doesn't hold.
        if (cachedTextRef == text && cachedResult != null
                && cachedResult.startLine >= 0 && cachedResult.endLine < lineCount
                && cursorLine >= cachedResult.startLine && cursorLine <= cachedResult.endLine) {
            String startLine = getLine(text, cachedResult.startLine);
            String endLine = getLine(text, cachedResult.endLine);
            if (startLine != null && startLine.trim().startsWith(".method ")
                    && endLine != null && endLine.trim().startsWith(".end method")) {
                cachedLine = cursorLine;
                cachedLength = text.length();
                return cachedResult;
            }
        }

        // Fast path: reuse a cached "not inside any method" result the same
        // way, for the header/field-region/between-methods case. See
        // cacheGapNull()'s field comment for why this matters.
        if (cachedTextRef == text && cachedResult == null
                && lineCount == cachedGapLineCount
                && cursorLine > cachedGapLowerLine && cursorLine < cachedGapUpperLine) {
            String curLine = getLine(text, cursorLine);
            String curTrimmed = curLine != null ? curLine.trim() : "";
            boolean selfOk = !curTrimmed.startsWith(".method ") && !curTrimmed.startsWith(".end method");
            boolean lowerOk = cachedGapLowerLine < 0
                    || (getLine(text, cachedGapLowerLine) != null && getLine(text, cachedGapLowerLine).trim().startsWith(".end method"));
            boolean upperOk = cachedGapUpperLine >= lineCount
                    || (getLine(text, cachedGapUpperLine) != null && getLine(text, cachedGapUpperLine).trim().startsWith(".method "));
            if (selfOk && lowerOk && upperOk) {
                cachedLine = cursorLine;
                cachedLength = text.length();
                return null;
            }
        }

        MethodInfo info = new MethodInfo();
        // Search upwards for .method
        for (int i = cursorLine; i >= 0; i--) {
            String line = getLine(text, i);
            if (line == null) break;
            String trimmed = line.trim();
            if (trimmed.startsWith(".method ")) {
                info.startLine = i;
                info.signature = trimmed;

                String[] tokens = trimmed.split("\\s+");
                if (tokens.length > 0) {
                    String methodNamePart = tokens[tokens.length - 1];
                    int pIndex = methodNamePart.indexOf('(');
                    if (pIndex != -1) {
                        info.name = methodNamePart.substring(0, pIndex);
                    } else {
                        info.name = methodNamePart;
                    }
                }
                break;
            }
            // If we hit another .end method while going up, we are not inside a method
            if (i < cursorLine && trimmed.startsWith(".end method")) {
                int gapUpper = findNextMethodLine(text, cursorLine + 1, lineCount);
                return cacheGapNull(text, cursorLine, lineCount, i, gapUpper);
            }
        }

        if (info.startLine == -1) {
            int gapUpper = findNextMethodLine(text, cursorLine + 1, lineCount);
            return cacheGapNull(text, cursorLine, lineCount, -1, gapUpper);
        }

        // Search downwards for .end method
        for (int j = info.startLine + 1; j < lineCount; j++) {
            String line = getLine(text, j);
            if (line == null) break;
            String trimmed = line.trim();
            if (trimmed.startsWith(".end method")) {
                info.endLine = j;
                // Cursor must be within [startLine, endLine]
                if (cursorLine <= j) {
                    cachedTextRef = text;
                    cachedLine = cursorLine;
                    cachedLength = text.length();
                    cachedResult = info;
                    return info;
                }
                // Cursor is past this method's end: a cacheable gap bounded
                // below by this .end method line.
                int gapUpper = findNextMethodLine(text, j + 1, lineCount);
                return cacheGapNull(text, cursorLine, lineCount, j, gapUpper);
            }
            // Safety: if we hit another .method while going down, the method was never closed.
            // We don't reliably know where this malformed method "ends", so don't cache a gap.
            if (trimmed.startsWith(".method ")) break;
        }

        return cacheUncacheableNull(text, cursorLine);
    }
    
    @SuppressLint("DefaultLocale")
    private static String getCurrentFieldName(CharSequence text, int cursorLine) {
        String line = getLine(text, cursorLine);
        if (line == null) return null;
        String trimmed = line.trim();
        if (trimmed.startsWith(".field ")) {
            int colonIndex = trimmed.indexOf(':');
            if (colonIndex != -1) {
                String fieldPart = trimmed.substring(0, colonIndex);
                String[] parts = fieldPart.split("\\s+");
                if (parts.length > 0) {
                    return String.format(Locale.US, "[%d] : %s", cursorLine + 1, parts[parts.length - 1]);
                }
            }
        }
        return null;
    }

    private static int getLineCount(CharSequence text) {
        if (text instanceof Content) {
            return ((Content) text).getLineCount();
        }
        int count = 1;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '\n') count++;
        }
        return count;
    }

    private static String getLine(CharSequence text, int index) {
        if (text instanceof Content content) {
            if (index < 0 || index >= content.getLineCount()) return null;
            return content.getLineString(index);
        } else {
            // Efficient line extraction for any CharSequence
            int start = 0;
            int count = 0;
            while (count < index) {
                int next = -1;
                for (int i = start; i < text.length(); i++) {
                    if (text.charAt(i) == '\n') {
                        next = i;
                        break;
                    }
                }
                if (next == -1) return null;
                start = next + 1;
                count++;
            }
            int end = -1;
            for (int i = start; i < text.length(); i++) {
                if (text.charAt(i) == '\n') {
                    end = i;
                    break;
                }
            }
            if (end == -1) end = text.length();
            return text.subSequence(start, end).toString();
        }
    }
    
    @SuppressLint("DefaultLocale")
    public static List<String> extractAllLabelLines(CharSequence text, int cursorLine) {
        return extractAllLabelLines(text, getMethodInfo(text, cursorLine));
    }

    @SuppressLint("DefaultLocale")
    public static List<String> extractAllLabelLines(CharSequence text, MethodInfo method) {
        List<String> labelLines = new ArrayList<>();
        if (method == null) return labelLines;
        
        for (int lineNum = method.startLine; lineNum <= method.endLine; lineNum++) {
            String line = getLine(text, lineNum);
            if (line == null) break;
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith(".field") || trimmed.startsWith(".method")) {
                continue;
            }
            
            for (Pattern p : LABEL_PATTERNS) {
                if (p.matcher(trimmed).find()) {
                    labelLines.add(String.format(Locale.US, "[%d] %s", lineNum + 1, trimmed));
                    break;
                }
            }
        }
        return labelLines;
    }
}
