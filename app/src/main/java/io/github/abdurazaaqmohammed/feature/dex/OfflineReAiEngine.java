package io.github.abdurazaaqmohammed.feature.dex;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import modder.hub.dexeditor.smali.DexPatchSuggester;

/**
 * Lightweight On-Device Reverse Engineering AI Advisor & Protection Guide Engine.
 *
 * <p>Runs 100% offline with ~0 MB memory overhead so it stays instant and crash-free
 * even on 4 GB RAM devices (e.g., Redmi Note 7 Pro). Optionally connects strictly to a
 * loopback ({@code 127.0.0.1}/{@code localhost}) local GGUF / llama.cpp / Ollama daemon
 * using tight method-level context slices so peak RAM remains safe.</p>
 */
public final class OfflineReAiEngine {

    public static final String DEFAULT_LOCAL_ENDPOINT = "http://127.0.0.1:8080/v1/chat/completions";
    private static final int MAX_CONTEXT_CHARS = 4200;
    private static final Pattern LOCALS_PATTERN = Pattern.compile("(?m)^\\s*\\.(locals|registers)\\s+(\\d+)");
    private static final Pattern REG_PATTERN = Pattern.compile("\\b([vp]\\d+)\\b");

    private OfflineReAiEngine() {}

    public static final class AnalysisReport {
        public final String summary;
        public final String protectionTags;
        public final String stepByStepGuide;
        public final String fridaSnippet;
        public final List<DexPatchSuggester.Suggestion> suggestions;

        AnalysisReport(String summary, String protectionTags, String stepByStepGuide,
                       String fridaSnippet, List<DexPatchSuggester.Suggestion> suggestions) {
            this.summary = summary;
            this.protectionTags = protectionTags;
            this.stepByStepGuide = stepByStepGuide;
            this.fridaSnippet = fridaSnippet;
            this.suggestions = suggestions;
        }
    }

    public static AnalysisReport analyzeClass(String className, String smaliCode, String javaCode) {
        String safeClass = className != null ? className.replace('/', '.') : "UnknownClass";
        if (safeClass.startsWith("L") && safeClass.endsWith(";") && safeClass.length() > 2) {
            safeClass = safeClass.substring(1, safeClass.length() - 1);
        }
        String lowerSmali = smaliCode != null ? smaliCode.toLowerCase(Locale.ROOT) : "";
        String lowerJava = javaCode != null ? javaCode.toLowerCase(Locale.ROOT) : "";
        String combined = lowerSmali + "\n" + lowerJava;

        Set<String> capabilities = new LinkedHashSet<>();
        List<String> guides = new ArrayList<>();
        StringBuilder frida = new StringBuilder();
        frida.append("// AP Manager Offline AI — Frida Hook Template for ").append(safeClass).append("\n");
        frida.append("Java.perform(function() {\n");
        frida.append("  var Cls = Java.use(\"").append(safeClass).append("\");\n");

        boolean hasHook = false;

        if (combined.contains("com/pairip") || combined.contains("pairip")) {
            capabilities.add("Google PairIP / Play Integrity");
            guides.add("1. PairIP Check: Run AP Manager -> Auto PairIP Remove + Enhanced SigKill Hook (restores orig signature & disables LicenseClient/SignatureCheck).");
        }
        if (combined.contains("get_signatures") || combined.contains("signinginfo")
                || combined.contains("checksignatures") || combined.contains("messagedigest")) {
            capabilities.add("APK Signature Verification");
            guides.add("2. Signature Verification: Run APK Signature Kill (Enhanced orig APK) or return SIGNATURE_MATCH/true in verification method.");
        }
        if (combined.contains("certificatepinner") || combined.contains("x509trustmanager")
                || combined.contains("checkservertrusted") || combined.contains("hostnameverifier")
                || combined.contains("sslerror")) {
            capabilities.add("SSL / Certificate Pinning");
            guides.add("3. SSL Pinning: Use 'Patch Suggestions' to bypass checkServerTrusted/CertificatePinner, or run Debug/MITM Patcher on the APK.");
            frida.append("  // Bypass X509TrustManager / CertificatePinner if present:\n");
            frida.append("  try { Cls.checkServerTrusted.implementation = function() { console.log('[SSL] checkServerTrusted bypassed'); }; } catch(e) {}\n");
            hasHook = true;
        }
        if (combined.contains("/system/bin/su") || combined.contains("magisk")
                || combined.contains("re.frida") || combined.contains("xposedbridge")
                || combined.contains("isdebuggerconnected") || combined.contains("tracerpid")) {
            capabilities.add("Root / Frida / Debugger Check");
            guides.add("4. Anti-Tamper / Root / Frida: Apply Smart Patch Suggestion -> force detection boolean method to return false (0x0).");
            hasHook = true;
        }
        if (combined.contains("billingclient") || combined.contains("purchase")
                || combined.contains("license")) {
            capabilities.add("Billing / License Reference (Audit Only)");
            guides.add("5. Store / License Reference: Keep server-verified entitlement & billing classes untouched.");
        }
        if (combined.contains("javax/crypto/cipher") || combined.contains("secretkeyspec")
                || combined.contains("ivparameterspec")) {
            capabilities.add("Symmetric Crypto (AES/Cipher)");
            guides.add("6. Cryptography Detected: Attach Frida / Live Process Debugger to inspect SecretKeySpec & Cipher.doFinal arguments.");
        }
        if (combined.contains("dexclassloader") || combined.contains("inmemorydexclassloader")
                || combined.contains("pathclassloader")) {
            capabilities.add("Dynamic DEX Loading / Packer Stage");
            guides.add("7. Dynamic Loader: Use Dump Helper / Jiagu Unpacker to capture unpacked DEX from memory on device.");
        }
        if (combined.contains("system.loadlibrary") || combined.contains("java/lang/system;->loadlibrary")
                || combined.contains(" native ")) {
            capabilities.add("Native JNI Bridge (.so)");
            guides.add("8. Native Code: Open APK -> lib/arm64-v8a/*.so in ELF / ARM64 Disassembler or Il2CppDumper to inspect JNI_OnLoad and exports.");
        }
        if (combined.contains("talsec") || combined.contains("freerasp") || combined.contains("appguard")
                || combined.contains("liapp") || combined.contains("appsealing") || combined.contains("promon")) {
            capabilities.add("Commercial RASP Shield (Talsec/AppGuard/LIAPP/Promon)");
            guides.add("9. RASP Shield: Combine Signature Kill (Enhanced) + Frida Gadget Hook + Root/Frida check bypass rather than patching only one Java check.");
        }
        if (combined.contains("flutter") || combined.contains("libflutter")) {
            capabilities.add("Flutter / BoringSSL");
            guides.add("10. Flutter Engine: Use AP Manager -> Flutter SSL Patcher to patch native ssl_crypto_x509_session_verify_cert_chain in libflutter.so.");
        }
        if (capabilities.isEmpty()) {
            capabilities.add("Standard Application Logic");
            guides.add("• No aggressive anti-tamper guard signatures seen in this class. Inspect strings, constants, and method calls directly.");
        }

        List<DexPatchSuggester.Suggestion> suggestions = smaliCode != null && !smaliCode.isEmpty()
                ? DexPatchSuggester.analyzeSmali(smaliCode)
                : new ArrayList<>();

        for (DexPatchSuggester.Suggestion s : suggestions) {
            if (s.category != null && s.category.contains("Billing")) continue;
            frida.append("  // Auto-detected [").append(s.category).append("] ").append(s.methodName).append("()\n");
            if ("Z".equals(s.returnType)) {
                boolean retVal = !"Anti-Tamper / Root / Frida".equals(s.category) && !"Ads / Update Blocker".equals(s.category);
                frida.append("  try { Cls.").append(s.methodName).append(".overload().implementation = function() { return ")
                        .append(retVal).append("; }; } catch(e) {}\n");
                hasHook = true;
            } else if ("V".equals(s.returnType)) {
                frida.append("  try { Cls.").append(s.methodName).append(".implementation = function() {}; } catch(e) {}\n");
                hasHook = true;
            }
        }
        if (!hasHook) {
            frida.append("  // Example: hook any method and trace return value:\n");
            frida.append("  // Cls.targetMethod.implementation = function() { return this.targetMethod(); };\n");
        }
        frida.append("});\n");

        int methodCount = countOccurrences(smaliCode, "\n.method ");
        int stringCount = countOccurrences(smaliCode, "const-string ");
        StringBuilder sum = new StringBuilder();
        sum.append("Class: ").append(safeClass).append("\n");
        sum.append("Stats: ~").append(methodCount).append(" Smali methods, ~").append(stringCount).append(" string constants\n");
        sum.append("Smart Patch Suggestions Found: ").append(suggestions.size()).append("\n\n");
        sum.append("Detected Mechanisms:\n");
        for (String cap : capabilities) {
            sum.append(" • ").append(cap).append("\n");
        }

        StringBuilder guideSb = new StringBuilder();
        for (String g : guides) {
            guideSb.append(g).append("\n\n");
        }
        if (!suggestions.isEmpty()) {
            guideSb.append("Top Suggested Method Patches:\n");
            for (int i = 0; i < Math.min(8, suggestions.size()); i++) {
                DexPatchSuggester.Suggestion s = suggestions.get(i);
                guideSb.append(" • [").append(s.category).append("] ")
                        .append(s.methodName).append("() -> ").append(s.actionLabel).append("\n");
            }
        }

        return new AnalysisReport(
                sum.toString().trim(),
                String.join(" | ", capabilities),
                guideSb.toString().trim(),
                frida.toString(),
                suggestions);
    }

    /**
     * MT Manager-inspired Dalvik Register Availability Analyzer near the cursor inside a Smali method.
     */
    public static String analyzeAvailableRegisters(String fullSmali, int cursorOffset) {
        if (fullSmali == null || fullSmali.isEmpty()) {
            return "Open a Smali method body to analyze free registers.";
        }
        int safePos = Math.max(0, Math.min(cursorOffset, fullSmali.length()));
        int methodStart = fullSmali.lastIndexOf(".method ", safePos);
        int methodEnd = fullSmali.indexOf(".end method", safePos);
        if (methodStart < 0 || methodEnd < 0 || methodEnd <= methodStart) {
            return "Place cursor inside a Smali .method ... .end method block to inspect free registers.";
        }
        String methodBlock = fullSmali.substring(methodStart, methodEnd);
        int relCursor = safePos - methodStart;

        int declaredLocals = 0;
        Matcher locMatcher = LOCALS_PATTERN.matcher(methodBlock);
        boolean isRegistersDirective = false;
        if (locMatcher.find()) {
            isRegistersDirective = "registers".equals(locMatcher.group(1));
            declaredLocals = Integer.parseInt(locMatcher.group(2));
        }

        Set<String> usedBefore = new LinkedHashSet<>();
        Set<String> usedAfter = new LinkedHashSet<>();
        Matcher regMatcher = REG_PATTERN.matcher(methodBlock);
        while (regMatcher.find()) {
            String reg = regMatcher.group(1);
            if (regMatcher.start() < relCursor) usedBefore.add(reg);
            else usedAfter.add(reg);
        }

        List<String> freeLocals = new ArrayList<>();
        int limit = isRegistersDirective ? declaredLocals : declaredLocals;
        for (int i = 0; i < limit; i++) {
            String vReg = "v" + i;
            if (!usedAfter.contains(vReg)) {
                freeLocals.add(vReg);
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("Declared .").append(isRegistersDirective ? "registers" : "locals").append(" ").append(declaredLocals).append("\n");
        sb.append("Unused AFTER cursor (safe to overwrite): ")
                .append(freeLocals.isEmpty() ? "None without bumping .locals" : String.join(", ", freeLocals))
                .append("\n");
        sb.append("Referenced before cursor: ")
                .append(usedBefore.isEmpty() ? "None" : String.join(", ", usedBefore))
                .append("\n");
        sb.append("Referenced after cursor: ")
                .append(usedAfter.isEmpty() ? "None" : String.join(", ", usedAfter));
        return sb.toString();
    }

    /**
     * Queries a user-hosted loopback GGUF/llama.cpp OpenAI-compatible server on device (127.0.0.1/localhost only).
     * Never opens outbound internet connections.
     */
    public static String askLocalLoopbackLlm(String endpointUrl, String question, String codeContext) throws Exception {
        String urlStr = (endpointUrl == null || endpointUrl.trim().isEmpty())
                ? DEFAULT_LOCAL_ENDPOINT
                : endpointUrl.trim();
        URI uri = new URI(urlStr);
        String host = uri.getHost();
        if (host == null || (!"127.0.0.1".equals(host) && !"localhost".equalsIgnoreCase(host) && !"::1".equals(host))) {
            throw new SecurityException("Offline AI Mode restricts LLM endpoint strictly to loopback (127.0.0.1 / localhost).");
        }

        String slice = sliceFocusedContext(codeContext);
        JsonObject payload = new JsonObject();
        payload.addProperty("model", "local-gguf");
        payload.addProperty("temperature", 0.2);
        payload.addProperty("max_tokens", 512);

        JsonArray messages = new JsonArray();
        JsonObject sys = new JsonObject();
        sys.addProperty("role", "system");
        sys.addProperty("content", "You are an expert Android reverse-engineering assistant analyzing Smali/Java code concisely.");
        messages.add(sys);

        JsonObject usr = new JsonObject();
        usr.addProperty("role", "user");
        usr.addProperty("content", (question != null ? question : "Explain this code and suggest safe audit hooks.")
                + "\n\nCode snippet:\n```\n" + slice + "\n```");
        messages.add(usr);
        payload.add("messages", messages);

        URL url = uri.toURL();
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(3000);
        conn.setReadTimeout(25000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json");
        try (OutputStream os = conn.getOutputStream()) {
            os.write(new Gson().toJson(payload).getBytes(StandardCharsets.UTF_8));
        }
        int status = conn.getResponseCode();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                status >= 400 ? conn.getErrorStream() : conn.getInputStream(), StandardCharsets.UTF_8))) {
            StringBuilder resp = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) resp.append(line).append('\n');
            if (status >= 400) {
                throw new Exception("Local LLM HTTP " + status + ": " + resp);
            }
            JsonObject json = new Gson().fromJson(resp.toString(), JsonObject.class);
            if (json != null && json.has("choices")) {
                JsonArray choices = json.getAsJsonArray("choices");
                if (choices.size() > 0) {
                    JsonObject msg = choices.get(0).getAsJsonObject().getAsJsonObject("message");
                    if (msg != null && msg.has("content")) {
                        return msg.get("content").getAsString().trim();
                    }
                }
            }
            return resp.toString();
        } finally {
            conn.disconnect();
        }
    }

    /**
     * Built-in Offline AI Crash, Compatibility & Code Diagnoser (0 MB model, 100% offline).
     */
    public static String diagnoseOfflineInput(String rawInput) {
        if (rawInput == null || rawInput.trim().isEmpty()) {
            return "Paste any Smali method, Java class, ARM64 instruction, or Android crash log / stacktrace to analyze offline.";
        }
        String lower = rawInput.toLowerCase(Locale.ROOT);
        StringBuilder out = new StringBuilder();
        boolean matchedCrash = false;

        out.append("=== AP Manager Built-In Offline AI Diagnostic ===\n\n");

        if (lower.contains("verifyerror") || lower.contains("register index") || lower.contains("stack size")) {
            matchedCrash = true;
            out.append("[1] Dalvik / ART VerifyError Detected\n");
            out.append("Cause: Method bytecode has mismatched .locals/.registers, invalid branch offset, stale try/catch range, or v > 255 register in const-string.\n");
            out.append("Fix: Use AP Manager -> Register Analyzer inside DEX Editor, keep .locals >= used v-regs, and re-compile clean.\n\n");
        }
        if (lower.contains("unsatisfiedlinkerror") || lower.contains("dlopen failed") || lower.contains("no matching abis")) {
            matchedCrash = true;
            out.append("[2] Native Library / ABI Load Failure\n");
            out.append("Cause: Device ABI missing (e.g., arm64-v8a vs armeabi-v7a), extractNativeLibs mismatch on Android 5/6 (API < 23), or .so not 4KB/16KB aligned.\n");
            out.append("Fix: Run Performance & Stability Fixer (16KB ZIP alignment) or Cross-Version Compat Patch (extractNativeLibs=true for API < 23).\n\n");
        }
        if (lower.contains("resources.arsc") || lower.contains("notfoundexception") || lower.contains("targeting s+")) {
            matchedCrash = true;
            out.append("[3] Manifest / Resource Table Error\n");
            out.append("Cause: Compressed resources.arsc (banned on Android 11+), missing android:exported on Android 12+, or broken split config.\n");
            out.append("Fix: Run APK Performance & Stability Fixer or Compat Patcher (Android 5+ to 17+ presets).\n\n");
        }
        if (lower.contains("linkageerror") || lower.contains("noclassdeffounderror") || lower.contains("classnotfoundexception")) {
            matchedCrash = true;
            out.append("[4] Class Resolution / LinkageError / ProGuard Keep Issue\n");
            out.append("Cause: Missing multidex class, split APK class missing after merge, or R8 desugar mismatch.\n");
            out.append("Fix: Check APK Flow & Controller Map to verify base + split DEX merge completeness.\n\n");
        }
        if (lower.contains("cleartext") || lower.contains("ssl") || lower.contains("certpathvalidatorexception")) {
            matchedCrash = true;
            out.append("[5] Network TLS / Cleartext Restriction\n");
            out.append("Cause: App blocks http:// cleartext or uses custom CertificatePinner on Android 9+.\n");
            out.append("Fix: Use Debuggable + MITM CA Patcher for authorized local traffic analysis.\n\n");
        }
        if (lower.contains(".method ") || lower.contains("invoke-") || lower.contains("const-")) {
            AnalysisReport r = analyzeClass("Snippet", rawInput, rawInput);
            out.append("[Smali / Method Analysis]\n");
            out.append(r.summary).append("\n\n");
            out.append("[Registers Near End]\n");
            out.append(analyzeAvailableRegisters(rawInput, rawInput.length() / 2)).append("\n\n");
            if (!r.stepByStepGuide.isEmpty()) {
                out.append("[Guides]\n").append(r.stepByStepGuide).append("\n");
            }
            matchedCrash = true;
        }
        if (!matchedCrash) {
            AnalysisReport r = analyzeClass("InputSnippet", rawInput, rawInput);
            out.append(r.summary).append("\n\n").append(r.stepByStepGuide);
        }
        return out.toString().trim();
    }

    public static String sliceFocusedContext(String code) {
        if (code == null) return "";
        if (code.length() <= MAX_CONTEXT_CHARS) return code;
        return code.substring(0, MAX_CONTEXT_CHARS) + "\n// ... [truncated for low-RAM local LLM context] ...";
    }

    private static int countOccurrences(String haystack, String needle) {
        if (haystack == null || needle == null || needle.isEmpty()) return 0;
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) != -1) {
            count++;
            idx += needle.length();
        }
        return count;
    }
}
