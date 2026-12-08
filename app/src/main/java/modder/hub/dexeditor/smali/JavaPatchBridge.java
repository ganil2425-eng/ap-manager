package modder.hub.dexeditor.smali;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hybrid Java-to-Smali Patch Bridge for DexEditor.
 *
 * <p>Allows editing decompiled Java code directly and translating common reverse-engineering edits
 * (string literal changes, constant/return overrides, empty/void method stubbing, and simple
 * numeric/boolean literal replacements) back into valid Smali for {@code classes.dex} assembly,
 * without requiring a heavy external javac/d8 toolchain on-device.
 */
public final class JavaPatchBridge {

    public static final class PatchResult {
        public final boolean patched;
        public final String patchedSmali;
        public final List<String> appliedChanges;
        public final String failureReason;

        private PatchResult(boolean patched, String patchedSmali, List<String> appliedChanges, String failureReason) {
            this.patched = patched;
            this.patchedSmali = patchedSmali;
            this.appliedChanges = appliedChanges;
            this.failureReason = failureReason;
        }

        public static PatchResult success(String smali, List<String> changes) {
            return new PatchResult(true, smali, changes, null);
        }

        public static PatchResult fail(String reason) {
            return new PatchResult(false, null, new ArrayList<>(), reason);
        }
    }

    public static final class MethodEntry {
        public final String name;
        public final String returnType;
        public final int paramCount;
        public final int bodyStart;
        public final int bodyEnd;
        public final String label;

        MethodEntry(String name, String returnType, int paramCount, int bodyStart, int bodyEnd, String label) {
            this.name = name;
            this.returnType = returnType;
            this.paramCount = paramCount;
            this.bodyStart = bodyStart;
            this.bodyEnd = bodyEnd;
            this.label = label;
        }
    }

    public static List<MethodEntry> listJavaMethods(String javaCode) {
        List<MethodEntry> entries = new ArrayList<>();
        if (javaCode == null || javaCode.isEmpty()) return entries;
        Pattern headerPattern = Pattern.compile(
                "(?:^|\\n)\\s*(?:(?:public|private|protected|static|final|synchronized|native|abstract|strictfp)\\s+)*" +
                "([\\w.$<>\\[\\]]+)\\s+([a-zA-Z_$][\\w$]*)\\s*\\(([^)]*)\\)\\s*(?:throws\\s+[\\w.,\\s$]+)?\\{");
        Matcher m = headerPattern.matcher(javaCode);
        while (m.find()) {
            String retType = m.group(1);
            String name = m.group(2);
            String params = m.group(3).trim();
            if ("if".equals(name) || "for".equals(name) || "while".equals(name) || "switch".equals(name) || "catch".equals(name)) {
                continue;
            }
            int paramCount = params.isEmpty() ? 0 : countTopLevelCommas(params) + 1;
            int openBrace = m.end() - 1;
            int closeBrace = findMatchingBrace(javaCode, openBrace);
            if (closeBrace > openBrace) {
                String label = retType + " " + name + "(" + (params.isEmpty() ? "" : params.length() > 28 ? params.substring(0, 25) + "..." : params) + ")";
                entries.add(new MethodEntry(name, retType, paramCount, openBrace + 1, closeBrace, label));
            }
        }
        return entries;
    }

    public static String replaceMethodBody(String javaCode, MethodEntry method, String newInnerBody) {
        if (javaCode == null || method == null || method.bodyStart < 0 || method.bodyEnd > javaCode.length()) {
            return javaCode;
        }
        return javaCode.substring(0, method.bodyStart)
                + "\n        " + newInnerBody + "\n    "
                + javaCode.substring(method.bodyEnd);
    }

    private static final class JavaMethod {
        final String name;
        final String returnType;
        final int paramCount;
        final String body;

        JavaMethod(String name, String returnType, int paramCount, String body) {
            this.name = name;
            this.returnType = returnType;
            this.paramCount = paramCount;
            this.body = body;
        }
    }

    private JavaPatchBridge() {}

    /**
     * Checks balanced braces/quotes in Java source to catch obvious syntax errors early.
     */
    public static String validateJavaBraces(String javaCode) {
        if (javaCode == null || javaCode.trim().isEmpty()) {
            return "Java source is empty.";
        }
        int braces = 0;
        int parens = 0;
        boolean inString = false;
        boolean inChar = false;
        boolean inLineComment = false;
        boolean inBlockComment = false;
        for (int i = 0; i < javaCode.length(); i++) {
            char c = javaCode.charAt(i);
            char next = i + 1 < javaCode.length() ? javaCode.charAt(i + 1) : '\0';
            if (inLineComment) {
                if (c == '\n') inLineComment = false;
                continue;
            }
            if (inBlockComment) {
                if (c == '*' && next == '/') {
                    inBlockComment = false;
                    i++;
                }
                continue;
            }
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (inChar) {
                if (c == '\\') {
                    i++;
                } else if (c == '\'') {
                    inChar = false;
                }
                continue;
            }
            if (c == '/' && next == '/') {
                inLineComment = true;
                i++;
            } else if (c == '/' && next == '*') {
                inBlockComment = true;
                i++;
            } else if (c == '"') {
                inString = true;
            } else if (c == '\'') {
                inChar = true;
            } else if (c == '{') {
                braces++;
            } else if (c == '}') {
                braces--;
                if (braces < 0) return "Unexpected closing brace '}' near offset " + i;
            } else if (c == '(') {
                parens++;
            } else if (c == ')') {
                parens--;
                if (parens < 0) return "Unexpected closing parenthesis ')' near offset " + i;
            }
        }
        if (inString) return "Unterminated string literal.";
        if (inChar) return "Unterminated character literal.";
        if (braces != 0) return "Unbalanced braces '{' / '}' (balance: " + braces + ").";
        if (parens != 0) return "Unbalanced parentheses '(' / ')' (balance: " + parens + ").";
        return null;
    }

    /**
     * Attempts to translate edits made between {@code originalJava} and {@code editedJava}
     * into {@code originalSmali}.
     */
    public static PatchResult applyJavaEditsToSmali(String originalJava, String editedJava, String originalSmali) {
        if (originalSmali == null || originalSmali.isEmpty()) {
            return PatchResult.fail("Original Smali source is unavailable for this class.");
        }
        String syntaxErr = validateJavaBraces(editedJava);
        if (syntaxErr != null) {
            return PatchResult.fail("Java syntax error: " + syntaxErr);
        }
        if (originalJava == null) originalJava = "";
        if (originalJava.equals(editedJava)) {
            return PatchResult.fail("No changes detected.");
        }

        String workingSmali = originalSmali;
        List<String> changes = new ArrayList<>();

        // 1. Apply method-level return / void stub overrides
        List<JavaMethod> origMethods = parseMethods(originalJava);
        List<JavaMethod> editMethods = parseMethods(editedJava);

        Map<String, JavaMethod> origByKey = new LinkedHashMap<>();
        for (JavaMethod m : origMethods) {
            origByKey.put(m.name + "#" + m.paramCount, m);
        }

        for (JavaMethod edited : editMethods) {
            String key = edited.name + "#" + edited.paramCount;
            JavaMethod orig = origByKey.get(key);
            if (orig == null || orig.body.equals(edited.body)) continue;

            String cleanBody = stripComments(edited.body).trim();
            String smaliOverride = buildSimpleReturnSmaliBody(edited.returnType, cleanBody);
            if (smaliOverride != null) {
                String updated = replaceSmaliMethodBody(workingSmali, edited.name, edited.paramCount, smaliOverride);
                if (updated != null) {
                    workingSmali = updated;
                    changes.add("Patched method " + edited.name + "() -> " + cleanBody);
                    continue;
                }
            }

            // Try string edits scoped inside this method
            List<String> origStrings = extractStrings(orig.body);
            List<String> editStrings = extractStrings(edited.body);
            if (origStrings.size() == editStrings.size()) {
                for (int i = 0; i < origStrings.size(); i++) {
                    String sOld = origStrings.get(i);
                    String sNew = editStrings.get(i);
                    if (!sOld.equals(sNew)) {
                        String replaced = replaceSmaliStringInMethod(workingSmali, edited.name, sOld, sNew);
                        if (replaced != null) {
                            workingSmali = replaced;
                            changes.add("Updated string in " + edited.name + "(): \"" + shorten(sOld) + "\" -> \"" + shorten(sNew) + "\"");
                        }
                    }
                }
            }
        }

        // 2. Fallback global string-literal diff (field initializers / remaining strings)
        if (changes.isEmpty()) {
            List<String> allOrigStrings = extractStrings(originalJava);
            List<String> allEditStrings = extractStrings(editedJava);
            if (allOrigStrings.size() == allEditStrings.size()) {
                for (int i = 0; i < allOrigStrings.size(); i++) {
                    String sOld = allOrigStrings.get(i);
                    String sNew = allEditStrings.get(i);
                    if (!sOld.equals(sNew)) {
                        String escapedOld = escapeForSmaliLiteral(sOld);
                        String escapedNew = escapeForSmaliLiteral(sNew);
                        String target = "\"" + escapedOld + "\"";
                        String replacement = "\"" + escapedNew + "\"";
                        if (workingSmali.contains(target)) {
                            workingSmali = workingSmali.replace(target, replacement);
                            changes.add("Updated string \"" + shorten(sOld) + "\" -> \"" + shorten(sNew) + "\"");
                        }
                    }
                }
            }
        }

        if (changes.isEmpty() || workingSmali.equals(originalSmali)) {
            return PatchResult.fail(
                    "Complex structural Java edits (new control flow, loops, or new methods/classes) " +
                    "cannot be auto-converted by the lightweight bridge yet.\n\n" +
                    "Supported auto-patches:\n" +
                    "• Changing string literals (\"...\")\n" +
                    "• Forcing return values (return true/false/0/1/null/\"str\";)\n" +
                    "• Emptying void methods ({} / return;)\n\n" +
                    "Tip: Use 'View Smali' to edit arbitrary Dalvik instructions directly.");
        }

        return PatchResult.success(workingSmali, changes);
    }

    private static String shorten(String s) {
        return s.length() > 32 ? s.substring(0, 29) + "..." : s;
    }

    private static String stripComments(String code) {
        return code.replaceAll("//[^\\n]*", "").replaceAll("/\\*[\\s\\S]*?\\*/", "");
    }

    private static List<String> extractStrings(String code) {
        List<String> list = new ArrayList<>();
        boolean inStr = false;
        boolean inLine = false;
        boolean inBlock = false;
        StringBuilder sb = null;
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            char next = i + 1 < code.length() ? code.charAt(i + 1) : '\0';
            if (inLine) {
                if (c == '\n') inLine = false;
                continue;
            }
            if (inBlock) {
                if (c == '*' && next == '/') {
                    inBlock = false;
                    i++;
                }
                continue;
            }
            if (inStr) {
                if (c == '\\' && i + 1 < code.length()) {
                    sb.append(c).append(code.charAt(++i));
                } else if (c == '"') {
                    inStr = false;
                    list.add(sb.toString());
                    sb = null;
                } else {
                    sb.append(c);
                }
                continue;
            }
            if (c == '/' && next == '/') {
                inLine = true;
                i++;
            } else if (c == '/' && next == '*') {
                inBlock = true;
                i++;
            } else if (c == '"') {
                inStr = true;
                sb = new StringBuilder();
            }
        }
        return list;
    }

    private static List<JavaMethod> parseMethods(String javaCode) {
        List<JavaMethod> methods = new ArrayList<>();
        Pattern headerPattern = Pattern.compile(
                "(?:^|\\n)\\s*(?:(?:public|private|protected|static|final|synchronized|native|abstract|strictfp)\\s+)*" +
                "([\\w.$<>\\[\\]]+)\\s+([a-zA-Z_$][\\w$]*)\\s*\\(([^)]*)\\)\\s*(?:throws\\s+[\\w.,\\s$]+)?\\{");
        Matcher m = headerPattern.matcher(javaCode);
        while (m.find()) {
            String retType = m.group(1);
            String name = m.group(2);
            String params = m.group(3).trim();
            if ("if".equals(name) || "for".equals(name) || "while".equals(name) || "switch".equals(name) || "catch".equals(name)) {
                continue;
            }
            int paramCount = 0;
            if (!params.isEmpty()) {
                paramCount = countTopLevelCommas(params) + 1;
            }
            int openBrace = m.end() - 1;
            int closeBrace = findMatchingBrace(javaCode, openBrace);
            if (closeBrace > openBrace) {
                String body = javaCode.substring(openBrace + 1, closeBrace);
                methods.add(new JavaMethod(name, retType, paramCount, body));
            }
        }
        return methods;
    }

    private static int countTopLevelCommas(String params) {
        int depth = 0;
        int commas = 0;
        for (int i = 0; i < params.length(); i++) {
            char c = params.charAt(i);
            if (c == '<' || c == '(' || c == '[') depth++;
            else if (c == '>' || c == ')' || c == ']') depth = Math.max(0, depth - 1);
            else if (c == ',' && depth == 0) commas++;
        }
        return commas;
    }

    private static int findMatchingBrace(String s, int openIdx) {
        int depth = 0;
        boolean inStr = false;
        boolean inChar = false;
        for (int i = openIdx; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inStr) {
                if (c == '\\') i++;
                else if (c == '"') inStr = false;
                continue;
            }
            if (inChar) {
                if (c == '\\') i++;
                else if (c == '\'') inChar = false;
                continue;
            }
            if (c == '"') inStr = true;
            else if (c == '\'') inChar = true;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    private static String buildSimpleReturnSmaliBody(String returnType, String cleanBody) {
        if ("void".equals(returnType)) {
            if (cleanBody.isEmpty() || "return;".equals(cleanBody)) {
                return "    .locals 0\n\n    return-void\n";
            }
            return null;
        }
        if ("boolean".equals(returnType)) {
            if ("return true;".equals(cleanBody)) {
                return "    .locals 1\n\n    const/4 v0, 0x1\n\n    return v0\n";
            }
            if ("return false;".equals(cleanBody)) {
                return "    .locals 1\n\n    const/4 v0, 0x0\n\n    return v0\n";
            }
            return null;
        }
        if ("int".equals(returnType) || "short".equals(returnType) || "byte".equals(returnType) || "char".equals(returnType)) {
            Matcher num = Pattern.compile("^return\\s+(-?\\d+)\\s*;$").matcher(cleanBody);
            if (num.matches()) {
                int val = Integer.parseInt(num.group(1));
                String constOp = formatIntConst(val);
                return "    .locals 1\n\n    " + constOp + "\n\n    return v0\n";
            }
            return null;
        }
        if ("long".equals(returnType)) {
            Matcher num = Pattern.compile("^return\\s+(-?\\d+)[lL]?\\s*;$").matcher(cleanBody);
            if (num.matches()) {
                long val = Long.parseLong(num.group(1));
                String hex = val < 0 ? "-0x" + Long.toHexString(-val) + "L" : "0x" + Long.toHexString(val) + "L";
                String op = (val >= -8 && val <= 7) ? "const-wide/16 v0, " + hex
                        : (val >= Short.MIN_VALUE && val <= Short.MAX_VALUE) ? "const-wide/16 v0, " + hex
                        : "const-wide v0, " + hex;
                return "    .locals 2\n\n    " + op + "\n\n    return-wide v0\n";
            }
            return null;
        }
        if ("return null;".equals(cleanBody)) {
            return "    .locals 1\n\n    const/4 v0, 0x0\n\n    return-object v0\n";
        }
        if ("String".equals(returnType) || "java.lang.String".equals(returnType) || "CharSequence".equals(returnType)) {
            Matcher str = Pattern.compile("^return\\s+\"((?:\\\\.|[^\"\\\\])*)\"\\s*;$").matcher(cleanBody);
            if (str.matches()) {
                return "    .locals 1\n\n    const-string v0, \"" + str.group(1) + "\"\n\n    return-object v0\n";
            }
        }
        return null;
    }

    private static String formatIntConst(int val) {
        String hex = val < 0 ? "-0x" + Integer.toHexString(-val) : "0x" + Integer.toHexString(val);
        if (val >= -8 && val <= 7) {
            return "const/4 v0, " + hex;
        } else if (val >= Short.MIN_VALUE && val <= Short.MAX_VALUE) {
            return "const/16 v0, " + hex;
        }
        return "const v0, " + hex;
    }

    private static String replaceSmaliMethodBody(String smali, String methodName, int expectedParamCount, String newBody) {
        Pattern methodPattern = Pattern.compile(
                "(?m)^(\\.method\\b[^\\n]*\\s+" + Pattern.quote(methodName) + "\\(([^)]*)\\)[^\\n]*\\n)([\\s\\S]*?)(^\\.end method\\b)");
        Matcher m = methodPattern.matcher(smali);
        while (m.find()) {
            String paramDesc = m.group(2);
            if (countSmaliParams(paramDesc) != expectedParamCount) continue;
            String header = m.group(1);
            String end = m.group(4);
            return smali.substring(0, m.start()) + header + newBody + end + smali.substring(m.end());
        }
        return null;
    }

    private static String replaceSmaliStringInMethod(String smali, String methodName, String oldLiteral, String newLiteral) {
        Pattern methodPattern = Pattern.compile(
                "(?m)^(\\.method\\b[^\\n]*\\s+" + Pattern.quote(methodName) + "\\([^)]*\\)[^\\n]*\\n)([\\s\\S]*?)(^\\.end method\\b)");
        Matcher m = methodPattern.matcher(smali);
        String target = "\"" + escapeForSmaliLiteral(oldLiteral) + "\"";
        String replacement = "\"" + escapeForSmaliLiteral(newLiteral) + "\"";
        while (m.find()) {
            String body = m.group(2);
            if (body.contains(target)) {
                String newBody = body.replace(target, replacement);
                return smali.substring(0, m.start(2)) + newBody + smali.substring(m.end(2));
            }
        }
        return null;
    }

    private static String escapeForSmaliLiteral(String raw) {
        // Java source strings already contain escape sequences (e.g. \n, \", \\).
        return raw;
    }

    private static int countSmaliParams(String desc) {
        if (desc == null || desc.isEmpty()) return 0;
        int count = 0;
        for (int i = 0; i < desc.length(); i++) {
            char c = desc.charAt(i);
            if (c == '[') {
                continue;
            } else if (c == 'L') {
                int semi = desc.indexOf(';', i);
                if (semi < 0) break;
                i = semi;
                count++;
            } else {
                count++;
            }
        }
        return count;
    }
}
