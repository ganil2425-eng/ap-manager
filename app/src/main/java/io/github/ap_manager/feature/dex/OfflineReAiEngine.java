package io.github.ap_manager.feature.dex;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.io.BufferedReader;
import java.io.InputStream;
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
    private static final Pattern METHOD_SIG_PATTERN = Pattern.compile("(?m)^\\s*\\.method\\s+([^\\r\\n]+)");
    private static final Pattern FLAG_CALL_PATTERN = Pattern.compile("(getBoolean|putBoolean|getString|getInt|getBooleanExtra|isEnabled|isDebug|FEATURE_|FLAG_)");
    private static final Pattern ARM_HEX_PATTERN = Pattern.compile("\\b([0-9a-fA-F]{8})\\b");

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
            capabilities.add("Play Integrity / PairIP Protection Signal");
            guides.add("1. Integrity Signal: Class references PairIP/License verification classes. Verify app signing and Play Integrity verdicts on your backend.");
        }
        if (combined.contains("get_signatures") || combined.contains("signinginfo")
                || combined.contains("checksignatures") || combined.contains("messagedigest")) {
            capabilities.add("APK Signature / Signing-Cert Verification");
            guides.add("2. Signature Verification: Class reads PackageManager signatures or MessageDigest to validate release signing keys.");
        }
        if (combined.contains("certificatepinner") || combined.contains("x509trustmanager")
                || combined.contains("checkservertrusted") || combined.contains("hostnameverifier")
                || combined.contains("sslerror")) {
            capabilities.add("SSL / Certificate Pinning & TLS");
            guides.add("3. TLS / Pinning: Check backup pin rotation, HostnameVerifier logic, and checkServerTrusted certificate chain handling.");
            frida.append("  // Diagnostic trace — inspect TLS pinning calls cleanly:\n");
            frida.append("  try { Cls.checkServerTrusted.implementation = function(c, t) { console.log('[TLS] checkServerTrusted auth=' + t); return this.checkServerTrusted(c, t); }; } catch(e) {}\n");
            hasHook = true;
        }
        if (combined.contains("/system/bin/su") || combined.contains("magisk")
                || combined.contains("re.frida") || combined.contains("xposedbridge")
                || combined.contains("isdebuggerconnected") || combined.contains("tracerpid")) {
            capabilities.add("Environment / Debugger Detection Signal");
            guides.add("4. Anti-Tamper Signal: Heuristic root/debugger/hook checks detected in this class alongside server checks.");
            hasHook = true;
        }
        if (combined.contains("com/android/billingclient") || combined.contains("billingclient")
                || combined.contains("revenuecat") || combined.contains("com/adapty")
                || combined.contains("qonversion") || combined.contains("com/huawei/hms/iap")
                || combined.contains("purchasesupdatedlistener") || combined.contains("querypurchasesasync")) {
            StringBuilder billingNote = new StringBuilder("Billing / Subscription SDK");
            if (combined.contains("billingclient")) billingNote.append(" (Google Play Billing)");
            if (combined.contains("revenuecat")) billingNote.append(" (RevenueCat)");
            if (combined.contains("adapty")) billingNote.append(" (Adapty)");
            if (combined.contains("qonversion")) billingNote.append(" (Qonversion)");
            capabilities.add(billingNote.toString());
            guides.add("5. Billing / Entitlement Architecture: Subscription checks enter via BillingClient / PurchasesUpdatedListener / CustomerInfo callbacks, persist entitlements in prefs/Room, and verify receipts server-side.");
        } else if (combined.contains("purchase") || combined.contains("subscription") || combined.contains("license")) {
            capabilities.add("Subscription / License Controller Reference");
            guides.add("5. Entitlement / License Reference: Inspect state getters, SharedPreferences keys, and server receipt verification callbacks cleanly.");
        }
        if (combined.contains("com/google/android/gms/ads") || combined.contains("com/applovin")
                || combined.contains("com/ironsource") || combined.contains("com/unity3d/ads")
                || combined.contains("com/bytedance/sdk") || combined.contains("com/mbridge")
                || combined.contains("mobileads") || combined.contains("interstitialad")) {
            capabilities.add("Ad SDK Controller (AdMob/AppLovin/Unity/Pangle)");
            guides.add("5b. Ad SDK Mapping: Initialization & ad loaders live in MobileAds.initialize / AppLovinSdk / InterstitialAd.load callbacks. Use AP Manager -> Kill Ads & Dialogs (Safe Callback Guard) to prevent frozen buttons.");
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
            guides.add("9. RASP Shield: Third-party runtime shielding SDK detected; inspect event telemetry callbacks and server policy.");
        }
        if (combined.contains("flutter") || combined.contains("libflutter")) {
            capabilities.add("Flutter / BoringSSL");
            guides.add("10. Flutter Engine: Native libflutter.so handles TLS via bundled BoringSSL rather than Java TrustManager.");
        }
        if (capabilities.isEmpty()) {
            capabilities.add("Standard Application Logic");
            guides.add("• No aggressive anti-tamper guard signatures seen in this class. Inspect strings, constants, and method calls directly.");
        }

        List<DexPatchSuggester.Suggestion> suggestions = smaliCode != null && !smaliCode.isEmpty()
                ? DexPatchSuggester.analyzeSmali(smaliCode)
                : new ArrayList<>();

        for (DexPatchSuggester.Suggestion s : suggestions) {
            frida.append("  // Diagnostic trace [").append(s.category).append("] ").append(s.methodName).append("()\n");
            frida.append("  try { Cls.").append(s.methodName).append(".implementation = function() { console.log('[Trace] ")
                    .append(s.methodName).append(" called'); return this.").append(s.methodName).append(".apply(this, arguments); }; } catch(e) {}\n");
            hasHook = true;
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
        InputStream rawStream = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        if (rawStream == null) {
            conn.disconnect();
            throw new Exception("Local LLM HTTP " + status + " (empty response stream)");
        }
        try (BufferedReader br = new BufferedReader(new InputStreamReader(rawStream, StandardCharsets.UTF_8))) {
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
            return "Paste any Smali method, Java class, ARM64 instruction, crash stacktrace, or pick an APK path to analyze offline.";
        }
        String trimmed = rawInput.trim();
        if (trimmed.length() < 512 && !trimmed.contains("\n")) {
            java.io.File targetFile = new java.io.File(trimmed);
            if (targetFile.exists()) {
                return explainAnyFileOffline(targetFile, "", null, null);
            }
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
        if (lower.contains("linkageerror") || lower.contains("noclassdeffounderror") || lower.contains("classnotfoundexception") || lower.contains("j$.nio")) {
            matchedCrash = true;
            out.append("[4] Class Resolution / LinkageError / Desugar Mismatch\n");
            out.append("Cause: Missing multidex class, split APK class missing after merge, or j$.nio.file desugaring mismatch on Android 8-10.\n");
            out.append("Fix: Check APK Flow & Controller Map to verify base + split DEX merge completeness, or update desugaring rules.\n\n");
        }
        if (lower.contains("securityexception") || lower.contains("receiver_not_exported") || lower.contains("pendingintent") || lower.contains("flag_immutable")) {
            matchedCrash = true;
            out.append("[5] Android 12-16 Runtime SecurityException\n");
            out.append("Cause: Missing RECEIVER_EXPORTED/NOT_EXPORTED flag (Android 13+), missing PendingIntent mutability flag (Android 12+), or missing foregroundServiceType.\n");
            out.append("Fix: Update targetSdk flags carefully or run Compat Patcher manifest compatibility audit.\n\n");
        }
        if (lower.contains("networkonmainthreadexception") || lower.contains("windowleaked") || lower.contains("outofmemoryerror") || lower.contains("renderprocessgone")) {
            matchedCrash = true;
            out.append("[6] Main-Thread / Window / Memory Crash\n");
            out.append("Cause: Blocking I/O on UI thread, dialog left open after Activity finish, oversized bitmap decode, or heavy WebView WASM OOM.\n");
            out.append("Fix: Move I/O to AppExecutors, dismiss dialogs in onDestroy, downsample bitmaps, and use native non-WASM rendering.\n\n");
        }
        if (lower.contains("cleartext") || lower.contains("ssl") || lower.contains("certpathvalidatorexception")) {
            matchedCrash = true;
            out.append("[7] Network TLS / Cleartext Restriction\n");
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
            out.append(explainCodeAndEditSafety(rawInput, "")).append("\n\n");
            AnalysisReport r = analyzeClass("InputSnippet", rawInput, rawInput);
            if (!r.stepByStepGuide.isEmpty()) {
                out.append(r.stepByStepGuide);
            }
        }
        String flags = extractFlagsAndControlPoints(rawInput);
        if (!flags.isEmpty()) {
            out.append("\n\n[Flags, Preferences & Branches Detected]\n").append(flags);
        }
        String arm = decodeArm64HexOrAsm(rawInput);
        if (!arm.isEmpty()) {
            out.append("\n\n[ARM64 Hex / Opcode Decode]\n").append(arm);
        }
        return out.toString().trim();
    }

    /**
     * Context-aware offline Q&A responder over Smali, Java/Kotlin, XML/Manifest, JSON, ARM64,
     * crash logs, and APK paths (English + Hinglish intent understanding).
     */
    public static String answerOfflineQuestion(String question, String codeContext) {
        String q = question == null ? "" : question.trim();
        String ql = q.toLowerCase(Locale.ROOT);
        String src = codeContext == null ? "" : codeContext;
        String trimmedSrc = src.trim();
        if (trimmedSrc.length() < 512 && !trimmedSrc.contains("\n")) {
            java.io.File targetFile = new java.io.File(trimmedSrc);
            if (targetFile.exists()) {
                return explainAnyFileOffline(targetFile, q, null, null);
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append("### Q: ").append(q.isEmpty() ? "Analyze Code" : q).append("\n\n");

        boolean hitSpecificTopic = false;

        // 1) Direct identifier / method lookup from the user's question
        String symbolMatches = findMentionedSymbolsInCode(q, src);
        if (!symbolMatches.isEmpty()) {
            hitSpecificTopic = true;
            sb.append("#### Matching Methods / Symbols in Code\n```\n").append(symbolMatches).append("\n```\n\n");
        }

        // 3) Strings, URLs & Constants intent
        if (ql.contains("string") || ql.contains("url") || ql.contains("http")
                || ql.contains("api") || ql.contains("link") || ql.contains("endpoint") || ql.contains("key")) {
            hitSpecificTopic = true;
            String urls = extractStringsAndUrls(src);
            sb.append("#### Extracted Strings & URLs\n```\n")
                    .append(urls.isEmpty() ? "No string literals or URLs found in this snippet." : urls)
                    .append("\n```\n\n");
        }

        // 4) Subscription / Billing / Ads / Protection audit intent
        if (ql.contains("subscription") || ql.contains("subscrib") || ql.contains("paywall") || ql.contains("billing")) {
            hitSpecificTopic = true;
            sb.append("#### Billing & Subscription Control Flow\n");
            sb.append("- **Play Billing / IAP Entry:** Look for `BillingClient`, `PurchasesUpdatedListener`, `queryPurchasesAsync`, and `Purchase.getPurchaseState()`.\n");
            sb.append("- **Wrapper SDKs:** Look for `com.revenuecat.purchases`, `com.adapty`, or `qonversion` entitlement caches (`CustomerInfo` / `EntitlementInfo`).\n");
            sb.append("- **State Storage:** Trace `SharedPreferences` / `DataStore` / Room DB keys and server verification callbacks cleanly.\n\n");
        }
        if (ql.contains("ad") || ql.contains("ads") || ql.contains("analytics") || ql.contains("telemetry") || ql.contains("tracking")) {
            hitSpecificTopic = true;
            sb.append("#### Ads & Telemetry Control Points\n");
            sb.append("- Ad loaders usually hook into `MobileAds.initialize`, `AppLovinSdk`, `InterstitialAd.load`, or `RewardedAd` callbacks.\n");
            sb.append("- To avoid frozen buttons when cleaning ads, preserve completion callbacks rather than deleting whole listeners.\n\n");
        }
        if (ql.contains("model") || ql.contains("gguf") || ql.contains("500") || ql.contains("llama")) {
            hitSpecificTopic = true;
            sb.append("#### Offline 50-500 MB Local LLM Support\n");
            sb.append("- Lightweight models for 4-6 GB RAM phones: **SmolLM2-360M Q4_K_M** (~260 MB) or **Qwen2.5-Coder-0.5B Q4_K_M** (~390 MB).\n");
            sb.append("- Start `llama-server -m model.gguf --port 8080` in Termux and tap **127.0.0.1 GGUF**.\n\n");
        }
        if (ql.contains("perm") || ql.contains("location") || ql.contains("camera") || ql.contains("mic")
                || ql.contains("audio") || ql.contains("storage") || ql.contains("privacy") || ql.contains("wifi")) {
            hitSpecificTopic = true;
            String permHits = extractMatchingLines(src, "permission", "checkselfpermission", "requestpermissions",
                    "location", "fusedlocation", "getlastlocation", "wifimanager", "telephonymanager");
            sb.append("#### Permissions & Privacy Control Points\n```\n")
                    .append(permHits.isEmpty() ? "No explicit runtime permission calls matched in this snippet." : permHits)
                    .append("\n```\n\n");
        }
        if (ql.contains("manifest") || ql.contains("activity") || ql.contains("service") || ql.contains("receiver")
                || ql.contains("provider") || ql.contains("exported") || ql.contains("intent") || ql.contains("deeplink")) {
            hitSpecificTopic = true;
            String compHits = extractMatchingLines(src, "<activity", "<service", "<receiver", "<provider",
                    "exported", "intent-filter", "scheme=", "authorities=", "startactivity", "sendbroadcast");
            sb.append("#### Manifest, Components & Intent Routing\n```\n")
                    .append(compHits.isEmpty() ? "No component or intent declarations matched in this snippet." : compHits)
                    .append("\n```\n\n");
        }
        if (ql.contains("ui") || ql.contains("layout") || ql.contains("view") || ql.contains("color")
                || ql.contains("theme") || ql.contains("dark") || ql.contains("button") || ql.contains("dialog")) {
            hitSpecificTopic = true;
            String uiHits = extractMatchingLines(src, "setcontentview", "findviewbyid", "recyclerview",
                    "alertdialog", "toast", "settext", "visibility", "android:text", "android:background");
            sb.append("#### UI, Layouts & Theme Bindings\n```\n")
                    .append(uiHits.isEmpty() ? "No direct layout/view inflation calls matched in this snippet." : uiHits)
                    .append("\n```\n\n");
        }
        if (ql.contains("obfus") || ql.contains("proguard") || ql.contains("r8") || ql.contains("reflect")
                || ql.contains("jni") || ql.contains("native") || ql.contains(".so")) {
            hitSpecificTopic = true;
            String nativeReflect = extractMatchingLines(src, "class.forname", "getdeclaredmethod", "getdeclaredfield",
                    "loadlibrary", " native ", "jni_", ".method public static native");
            sb.append("#### Reflection, Obfuscation & Native JNI Surface\n```\n")
                    .append(nativeReflect.isEmpty() ? "No reflection or JNI bridge symbols matched in this snippet." : nativeReflect)
                    .append("\n```\n\n");
        }
        if (ql.contains("crypto") || ql.contains("aes") || ql.contains("encrypt") || ql.contains("decrypt")
                || ql.contains("hash") || ql.contains("keystore") || ql.contains("sqlite") || ql.contains("room")) {
            hitSpecificTopic = true;
            String cryptoHits = extractMatchingLines(src, "cipher", "secretkeyspec", "ivparameterspec",
                    "messagedigest", "keystore", "sqlite", "room", "encryptedsharedpreferences");
            sb.append("#### Cryptography & Local Data Layer\n```\n")
                    .append(cryptoHits.isEmpty() ? "No explicit crypto or database APIs matched in this snippet." : cryptoHits)
                    .append("\n```\n\n");
        }

        // 5) Flags / Prefs / Branches intent
        String flags = extractFlagsAndControlPoints(src);
        if (ql.contains("flag") || ql.contains("pref") || ql.contains("control") || ql.contains("branch") || ql.contains("kaha")) {
            hitSpecificTopic = true;
            sb.append("#### Flags, Preferences & Control Points\n```\n")
                    .append(flags.isEmpty() ? "No explicit SharedPreferences/Intent flags detected in this snippet." : flags)
                    .append("\n```\n\n");
        }

        // 6) Safe-to-Edit / Crash / Register / ARM64 intent
        if (ql.contains("safe") || ql.contains("edit") || ql.contains("change") || ql.contains("kaha")
                || ql.contains("risk") || ql.contains("patch") || ql.contains("flow")
                || ql.contains("explain") || ql.contains("samjh") || ql.contains("kaise") || ql.contains("what") || ql.contains("kya")) {
            hitSpecificTopic = true;
            sb.append(explainCodeAndEditSafety(src, "")).append("\n\n");
        }

        String arm = decodeArm64HexOrAsm(src);
        if ((ql.contains("arm") || ql.contains("hex")) && !arm.isEmpty()) {
            hitSpecificTopic = true;
            sb.append("#### ARM64 Decode\n```\n").append(arm).append("\n```\n\n");
        }

        if (ql.contains("reg") || ql.contains("locals") || ql.contains("verify")) {
            hitSpecificTopic = true;
            sb.append("#### Register & Locals Budget\n```\n")
                    .append(analyzeAvailableRegisters(src, src.length() / 2))
                    .append("\n```\n\n");
        }

        String crash = (ql.contains("crash") || ql.contains("error") || ql.contains("exception")
                || ql.contains("fix") || ql.contains("lag") || ql.contains("hang")
                || src.toLowerCase(Locale.ROOT).contains("exception")
                || src.toLowerCase(Locale.ROOT).contains("error"))
                ? diagnoseOfflineInput(src.isEmpty() ? q : src) : "";
        if (!crash.isEmpty()) {
            hitSpecificTopic = true;
            sb.append("#### Crash & Performance Diagnosis\n```\n").append(crash).append("\n```\n\n");
        }

        // Fallback if question didn't trigger any specific intent
        if (!hitSpecificTopic) {
            AnalysisReport r = analyzeClass("InspectedClass", src, src);
            sb.append(explainCodeAndEditSafety(src, "")).append("\n\n");
            sb.append("#### SDK Signals & Architecture Summary\n```\n").append(r.summary).append("\n```\n\n");
            if (!flags.isEmpty()) {
                sb.append("#### Control Flags & Branches\n```\n").append(flags).append("\n```\n\n");
            }
        }
        return sb.toString().trim();
    }

    private static String findMentionedSymbolsInCode(String question, String code) {
        if (question == null || code == null || question.isEmpty() || code.isEmpty()) return "";
        List<String> terms = new ArrayList<>();
        for (String raw : question.replace("(", " ").replace(")", " ").replace("?", " ").split("[\\s,;:.]+")) {
            String t = raw.trim();
            if (t.length() >= 3 && !isStopWord(t)) terms.add(t.toLowerCase(Locale.ROOT));
        }
        if (terms.isEmpty()) return "";

        String[] lines = code.split("\n", -1);
        StringBuilder out = new StringBuilder();
        int hits = 0;
        int limit = Math.min(lines.length, 6000);
        for (int i = 0; i < limit && hits < 24; i++) {
            String trimmed = lines[i].trim();
            if (trimmed.isEmpty()) continue;
            String low = trimmed.toLowerCase(Locale.ROOT);
            for (String term : terms) {
                if (low.contains(term)) {
                    out.append("L").append(i + 1).append(": ").append(shortenLine(trimmed)).append('\n');
                    hits++;
                    break;
                }
            }
        }
        return out.toString().trim();
    }

    private static String extractStringsAndUrls(String code) {
        if (code == null || code.isEmpty()) return "";
        String[] lines = code.split("\n", -1);
        StringBuilder out = new StringBuilder();
        int count = 0;
        int limit = Math.min(lines.length, 5000);
        for (int i = 0; i < limit && count < 28; i++) {
            String t = lines[i].trim();
            if (t.contains("https://") || t.contains("http://") || t.startsWith("const-string") || t.contains("\"")) {
                if (t.startsWith("import ") || t.startsWith("package ")) continue;
                out.append("L").append(i + 1).append(": ").append(shortenLine(t)).append('\n');
                count++;
            }
        }
        return out.toString().trim();
    }

    /**
     * Deep offline APK analyzer & multi-DEX searcher powered by Rust zero-copy engine.
     * Answers manifest, permission, telemetry, ad, native 16KB ELF, and class/method/string queries.
     */
    public static String answerApkQuestionOffline(java.io.File apkFile, String question) {
        StringBuilder sb = new StringBuilder();
        String q = question == null ? "" : question.trim();
        String ql = q.toLowerCase(Locale.ROOT);
        sb.append("## Offline AI APK Deep Search\n");
        sb.append("**APK:** `").append(apkFile.getName()).append("`\n\n");
        if (!q.isEmpty()) sb.append("**Question:** ").append(q).append("\n\n");

        // 1. Manifest & Permissions (Rust zero-alloc AXML)
        String man = io.github.ap_manager.util.nativecore.RustFastCore.readManifestQuick(apkFile);
        if (man != null && !man.isEmpty()) {
            sb.append("### Manifest & Permissions Summary\n```\n").append(man).append("\n```\n\n");
        }

        // 2. Multi-DEX SDK & Architecture Pre-Scan (Rust)
        io.github.ap_manager.util.nativecore.RustFastCore.ApkDexSummary dexSum =
                io.github.ap_manager.util.nativecore.RustFastCore.scanApkDex(apkFile, 12);
        if (dexSum != null) {
            sb.append("### DEX Index Overview\n");
            sb.append("- **DEX files:** ").append(dexSum.dexCount)
                    .append(" | **Classes:** ").append(dexSum.totalClasses)
                    .append(" | **Methods:** ").append(dexSum.totalMethods)
                    .append(" | **Strings:** ").append(dexSum.totalStrings).append("\n\n");
            appendHintGroup(sb, "Billing / IAP Hints", dexSum.billingHints);
            appendHintGroup(sb, "DRM / Integrity / PairIP Signals", dexSum.drmIntegrityHints);
            appendHintGroup(sb, "SSL / Pinning Hints", dexSum.sslHints);
            appendHintGroup(sb, "Ad SDK Hints", dexSum.adHints);
            appendHintGroup(sb, "Tamper / Root / Frida Signals", dexSum.tamperHints);
        }

        // 3. 16 KB ELF Check when question asks about native/lib/16kb/crash or general overview
        io.github.ap_manager.util.nativecore.RustFastCore.Elf16KbAuditResult elfRes = null;
        if (q.isEmpty() || ql.contains("16kb") || ql.contains(".so") || ql.contains("native")
                || ql.contains("elf") || ql.contains("crash") || ql.contains("lib")) {
            elfRes = io.github.ap_manager.util.nativecore.RustFastCore.auditApk16KbElf(apkFile);
            if (elfRes != null && (!elfRes.passed.isEmpty() || !elfRes.failed.isEmpty())) {
                sb.append("### 64-bit Native Libraries (16 KB ELF Audit)\n```\n");
                sb.append("PASS: ").append(elfRes.passed.size()).append(" | LEGACY (<16KB): ").append(elfRes.failed.size()).append('\n');
                for (String f : elfRes.failed) sb.append("! ").append(f).append('\n');
                for (int i = 0; i < Math.min(6, elfRes.passed.size()); i++) sb.append("ok ").append(elfRes.passed.get(i)).append('\n');
                sb.append("```\n\n");
            }
        }

        appendApkFlowAndEditGuide(apkFile, q, dexSum, elfRes, sb);

        // 4. Active Multi-Table DEX Search across Strings, Classes, Methods, and Fields
        if (!q.isEmpty()) {
            Set<String> terms = buildApkSearchTerms(q);
            int searched = 0;
            for (String term : terms) {
                if (searched >= 4) break;
                List<String> strHits = io.github.ap_manager.util.nativecore.RustFastCore.searchApkDexFast(apkFile, term, 0, false, 12);
                List<String> clsHits = io.github.ap_manager.util.nativecore.RustFastCore.searchApkDexFast(apkFile, term, 1, false, 10);
                List<String> mthHits = io.github.ap_manager.util.nativecore.RustFastCore.searchApkDexFast(apkFile, term, 2, false, 12);
                List<String> fldHits = io.github.ap_manager.util.nativecore.RustFastCore.searchApkDexFast(apkFile, term, 3, false, 8);
                int total = (strHits != null ? strHits.size() : 0) + (clsHits != null ? clsHits.size() : 0)
                        + (mthHits != null ? mthHits.size() : 0) + (fldHits != null ? fldHits.size() : 0);
                if (total == 0) continue;
                searched++;
                sb.append("### DEX Matches for `").append(term).append("` (").append(total).append(" hits)\n```\n");
                if (clsHits != null) for (String h : clsHits) sb.append(h).append('\n');
                if (mthHits != null) for (String h : mthHits) sb.append(h).append('\n');
                if (fldHits != null) for (String h : fldHits) sb.append(h).append('\n');
                if (strHits != null) for (String h : strHits) sb.append(h).append('\n');
                sb.append("```\n\n");
            }
            if (searched == 0) {
                sb.append("> No exact DEX matches found for query keywords. Try specific terms like `location`, `firebase`, `https://`, `BillingClient`, `pairip`, or a class/method name.\n");
            }
        } else {
            sb.append("> Tip: Ask any question above (e.g. `where is location used?`, `find tracking analytics`, `find https:// urls`, `check billing classes`).\n");
        }
        return sb.toString().trim();
    }

    private static void appendHintGroup(StringBuilder sb, String title, Set<String> items) {
        if (items == null || items.isEmpty()) return;
        sb.append("- **").append(title).append(":** ");
        int i = 0;
        for (String item : items) {
            if (i > 0) sb.append(", ");
            sb.append('`').append(item).append('`');
            if (++i >= 8) break;
        }
        sb.append('\n');
    }

    private static Set<String> buildApkSearchTerms(String question) {
        Set<String> terms = new LinkedHashSet<>();
        String ql = question.toLowerCase(Locale.ROOT);
        if (ql.contains("location") || ql.contains("gps") || ql.contains("fused")) {
            terms.add("LocationManager");
            terms.add("FusedLocation");
            terms.add("getLastLocation");
        }
        if (ql.contains("track") || ql.contains("telemetry") || ql.contains("analytics") || ql.contains("firebase")) {
            terms.add("firebase/analytics");
            terms.add("appsflyer");
            terms.add("crashlytics");
        }
        if (ql.contains("url") || ql.contains("api") || ql.contains("server") || ql.contains("http")) {
            terms.add("https://");
            terms.add("okhttp");
            terms.add("retrofit");
        }
        if (ql.contains("ad") || ql.contains("ads") || ql.contains("banner")) {
            terms.add("gms/ads");
            terms.add("applovin");
            terms.add("ironsource");
        }
        if (ql.contains("login") || ql.contains("auth") || ql.contains("profile") || ql.contains("token")) {
            terms.add("login");
            terms.add("oauth");
            terms.add("token");
        }
        if (ql.contains("billing") || ql.contains("subscrib") || ql.contains("paywall") || ql.contains("premium") || ql.contains("pro")) {
            terms.add("BillingClient");
            terms.add("revenuecat");
            terms.add("isPremium");
        }
        if (ql.contains("pairip") || ql.contains("protect") || ql.contains("root") || ql.contains("frida")) {
            terms.add("pairip");
            terms.add("Integrity");
            terms.add("isDebuggerConnected");
        }
        for (String raw : question.replace("(", " ").replace(")", " ").replace("?", " ").split("[\\s,;]+")) {
            String t = raw.trim();
            if (t.length() >= 3 && !isStopWord(t)) terms.add(t);
        }
        return terms;
    }

    private static boolean isStopWord(String w) {
        String l = w.toLowerCase(Locale.ROOT);
        return l.equals("the") || l.equals("this") || l.equals("that") || l.equals("what")
                || l.equals("does") || l.equals("from") || l.equals("where") || l.equals("which")
                || l.equals("with") || l.equals("kaha") || l.equals("kaise") || l.equals("kya")
                || l.equals("hai") || l.equals("hain") || l.equals("karo") || l.equals("batao")
                || l.equals("code") || l.equals("file") || l.equals("safe") || l.equals("edit")
                || l.equals("explain") || l.equals("how") || l.equals("fix") || l.equals("why");
    }

    public static String extractFlagsAndControlPoints(String code) {
        if (code == null || code.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        Matcher mm = METHOD_SIG_PATTERN.matcher(code);
        int mCount = 0;
        while (mm.find() && mCount < 10) {
            sb.append("- Method: ").append(mm.group(1).trim()).append('\n');
            mCount++;
        }
        String[] lines = code.split("\n");
        int hits = 0;
        for (int i = 0; i < lines.length && hits < 18; i++) {
            String l = lines[i].trim();
            if (l.isEmpty()) continue;
            if (FLAG_CALL_PATTERN.matcher(l).find() || l.startsWith("if-eqz ") || l.startsWith("if-nez ")
                    || l.contains("SharedPreferences") || l.contains("getBoolean")) {
                sb.append("  L").append(i + 1).append(": ").append(l).append('\n');
                hits++;
            }
        }
        return sb.toString().trim();
    }

    public static String decodeArm64HexOrAsm(String input) {
        if (input == null || input.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        Matcher m = ARM_HEX_PATTERN.matcher(input);
        int count = 0;
        while (m.find() && count < 12) {
            String hex = m.group(1).toUpperCase(Locale.ROOT);
            String desc = switch (hex) {
                case "D65F03C0", "C0035FD6" -> "RET (Return from subroutine)";
                case "D503201F", "1F2003D5" -> "NOP (No-operation padding)";
                case "52800000", "00008052" -> "MOV W0, #0 (Return false / 0)";
                case "52800020", "20008052" -> "MOV W0, #1 (Return true / 1)";
                case "D2800000", "000080D2" -> "MOV X0, #0 (Return 64-bit 0 / null)";
                case "D2800020", "200080D2" -> "MOV X0, #1 (Return 64-bit 1)";
                default -> null;
            };
            if (desc != null) {
                sb.append("- 0x").append(hex).append(" -> ").append(desc).append('\n');
                count++;
            }
        }
        return sb.toString().trim();
    }

    public static String sliceFocusedContext(String code) {
        return sliceFocusedContext(code, MAX_CONTEXT_CHARS);
    }

    /**
     * Extracts a bounded context slice (header + key entrypoints + tail) for low-RAM local LLMs
     * and Online AI HTTP payloads without exceeding API token/size limits.
     */
    public static String sliceFocusedContext(String code, int maxChars) {
        if (code == null) return "";
        int cap = Math.max(512, maxChars);
        if (code.length() <= cap) return code;
        int headLen = (cap * 60) / 100;
        int tailLen = cap - headLen;
        return code.substring(0, headLen)
                + "\n// ... [middle " + (code.length() - cap) + " chars omitted cleanly for token/RAM efficiency] ...\n"
                + code.substring(code.length() - tailLen);
    }

    /**
     * Pure-offline structural flow explainer & Safe-vs-Risky Edit Advisor for Smali, Java/Kotlin,
     * AndroidManifest/XML layouts, and JSON/Gradle configs (0 MB extra RAM).
     */
    public static String explainCodeAndEditSafety(String code, String fileNameOrType) {
        if (code == null || code.trim().isEmpty()) {
            return "## Offline Code Flow & Edit Safety\n\nPaste or open any Smali, Java, Kotlin, XML, or JSON file to analyze its flow and safe-edit zones offline.";
        }
        String src = code;
        String lower = src.toLowerCase(Locale.ROOT);
        String hint = fileNameOrType == null ? "" : fileNameOrType.toLowerCase(Locale.ROOT);
        String[] lines = src.split("\n", -1);

        boolean isSmali = hint.endsWith(".smali") || lower.contains("\n.method ") || src.trim().startsWith(".class ");
        boolean isXml = hint.endsWith(".xml") || src.trim().startsWith("<");
        boolean isManifest = isXml && (hint.contains("androidmanifest") || lower.contains("<manifest") || lower.contains("<application"));
        boolean isJson = hint.endsWith(".json") || (src.trim().startsWith("{") && !isSmali);
        String lang = isSmali ? "Smali Bytecode"
                : (isManifest ? "AndroidManifest XML"
                : (isXml ? "Android XML / Layout / Resource"
                : (isJson ? "JSON Config" : "Java / Kotlin Source")));

        StringBuilder md = new StringBuilder();
        md.append("## Offline AI Code Flow & Safe-Edit Map\n\n");
        md.append("- **Detected Type:** `").append(lang).append("`");
        if (fileNameOrType != null && !fileNameOrType.trim().isEmpty()) {
            md.append(" (`").append(fileNameOrType.trim()).append("`)");
        }
        md.append('\n');
        md.append("- **Size:** ").append(lines.length).append(" lines, ").append(src.length()).append(" chars\n");

        // Role / Super / Imports / Entry points
        List<String> structure = new ArrayList<>();
        List<String> behaviors = new ArrayList<>();
        List<String> safeZones = new ArrayList<>();
        List<String> cautionZones = new ArrayList<>();
        List<String> riskZones = new ArrayList<>();

        if (lower.contains("setcontentview") || lower.contains("toast") || lower.contains("alertdialog")
                || lower.contains("findviewbyid") || lower.contains("recyclerview")) {
            behaviors.add("UI / View / Dialog rendering");
        }
        if (lower.contains("okhttp") || lower.contains("httpurlconnection") || lower.contains("retrofit")
                || lower.contains("webview") || lower.contains("https://")) {
            behaviors.add("Network / HTTP / WebView communication");
        }
        if (lower.contains("sharedpreferences") || lower.contains("sqlite") || lower.contains("fileoutputstream")
                || lower.contains("roomdatabase") || lower.contains("datastore")) {
            behaviors.add("Persistent storage (Prefs / DB / File I/O)");
        }
        if (lower.contains("checkselfpermission") || lower.contains("requestpermissions")
                || lower.contains("packagemanager") || lower.contains("uses-permission")) {
            behaviors.add("Android permissions / PackageManager queries");
        }
        if (lower.contains("executor") || lower.contains("handler") || lower.contains("thread")
                || lower.contains("coroutine") || lower.contains("asynctask")) {
            behaviors.add("Background threading / async UI callbacks");
        }
        if (lower.contains("loadlibrary") || lower.contains(" native ") || lower.contains("jni")) {
            behaviors.add("Native JNI bridge (.so)");
        }

        int scanLimit = Math.min(lines.length, 4000);
        for (int i = 0; i < scanLimit; i++) {
            String t = lines[i].trim();
            if (t.isEmpty()) continue;
            int ln = i + 1;

            if (isSmali) {
                if (t.startsWith(".class ") || t.startsWith(".super ") || t.startsWith(".implements ")) {
                    if (structure.size() < 8) structure.add("L" + ln + ": " + t);
                } else if (t.startsWith(".method ")) {
                    if (structure.size() < 18) structure.add("L" + ln + ": " + t);
                    if (t.contains("<init>") || t.contains("<clinit>") || t.contains(" native ")) {
                        if (riskZones.size() < 10) riskZones.add("L" + ln + ": Constructor/static-init/native signature (`" + t + "`) — changing params/types breaks callers or JNI.");
                    }
                } else if (t.startsWith(".locals ") || t.startsWith(".registers ")) {
                    if (riskZones.size() < 10) riskZones.add("L" + ln + ": `" + t + "` — lowering below used `vN` registers causes instant Dalvik `VerifyError`.");
                } else if (t.startsWith(":try_start") || t.startsWith(":try_end") || t.startsWith(".catch")) {
                    if (riskZones.size() < 10) riskZones.add("L" + ln + ": Try/catch boundary (`" + t + "`) — deleting one side without `.catch` corrupts DEX CFG.");
                } else if (t.startsWith("if-") || t.contains("SharedPreferences") || t.contains("getBoolean")) {
                    if (cautionZones.size() < 10) cautionZones.add("L" + ln + ": Branch/config check (`" + shortenLine(t) + "`) — verify both false & true targets before modifying.");
                } else if (t.startsWith("const-string")) {
                    if (safeZones.size() < 10) safeZones.add("L" + ln + ": String literal (`" + shortenLine(t) + "`) — safe if same register `vN` stays intact.");
                }
            } else if (isXml) {
                if (t.startsWith("<manifest") || t.startsWith("<application") || t.startsWith("<activity")
                        || t.startsWith("<service") || t.startsWith("<receiver") || t.startsWith("<provider")
                        || t.startsWith("<uses-sdk") || t.startsWith("<uses-permission")) {
                    if (structure.size() < 18) structure.add("L" + ln + ": " + shortenLine(t));
                }
                if (t.contains("<provider") || t.contains("authorities=") || t.contains("android:name=")) {
                    if (riskZones.size() < 10) riskZones.add("L" + ln + ": Component/class/authority binding (`" + shortenLine(t) + "`) — renaming breaks class lookup or FileProvider startup.");
                } else if (t.contains("@+id/") || t.contains("@id/")) {
                    if (riskZones.size() < 10) riskZones.add("L" + ln + ": View ID (`" + shortenLine(t) + "`) — deleting/renaming breaks Java `findViewById` (`NullPointerException`).");
                } else if (t.contains("android:exported") || t.contains("uses-permission") || t.contains("SdkVersion")) {
                    if (cautionZones.size() < 10) cautionZones.add("L" + ln + ": Android compat/permission rule (`" + shortenLine(t) + "`) — test runtime behavior on API 31+ (exported/permissions).");
                } else if (t.contains("android:text=") || t.contains("android:hint=") || t.contains("android:padding")
                        || t.contains("android:visibility=") || t.contains("android:textColor=") || t.contains("android:textSize=")) {
                    if (safeZones.size() < 10) safeZones.add("L" + ln + ": UI text/style attribute (`" + shortenLine(t) + "`) — normally safe to adjust.");
                }
            } else {
                if (t.startsWith("class ") || t.startsWith("public class ") || t.startsWith("public final class ")
                        || t.startsWith("override fun ") || t.startsWith("fun ")
                        || ((t.startsWith("public ") || t.startsWith("private ") || t.startsWith("protected ")) && t.contains("(") && !t.contains(";"))) {
                    if (structure.size() < 18) structure.add("L" + ln + ": " + shortenLine(t));
                }
                if (t.contains(" native ") || t.contains("System.loadLibrary") || t.contains("@Keep")) {
                    if (riskZones.size() < 10) riskZones.add("L" + ln + ": JNI/Reflection symbol (`" + shortenLine(t) + "`) — renaming breaks native or reflection linkage.");
                } else if (t.startsWith("if ") || t.startsWith("if(") || t.contains("synchronized") || t.contains("onDestroy(") || t.contains("runOnUi")) {
                    if (cautionZones.size() < 10) cautionZones.add("L" + ln + ": Control/lifecycle guard (`" + shortenLine(t) + "`) — preserve callbacks & thread safety.");
                } else if (t.contains("setText(") || t.contains("setHint(") || t.contains("Toast.makeText") || t.contains("Log.")) {
                    if (safeZones.size() < 10) safeZones.add("L" + ln + ": UI label / diagnostic log (`" + shortenLine(t) + "`) — safe for wording or logging adjustments.");
                }
            }
        }

        if (!behaviors.isEmpty()) {
            md.append("- **Active Subsystems:** ").append(String.join(", ", behaviors)).append('\n');
        }
        md.append('\n');

        if (!structure.isEmpty()) {
            md.append("### Architecture & Entrypoints\n```\n");
            for (String s : structure) md.append(s).append('\n');
            md.append("```\n\n");
        }

        md.append("### Safe vs Risky Edit Map\n");
        md.append("**1. Safe Edit Zones (Low Crash Risk)**\n");
        if (safeZones.isEmpty()) {
            md.append("- Display strings, padding/margins, colors, `Log.` statements, and unreferenced helper constants.\n");
        } else {
            for (String s : safeZones) md.append("- ").append(s).append('\n');
        }
        md.append("\n**2. Caution Zones (Test After Editing)**\n");
        if (cautionZones.isEmpty()) {
            md.append("- Conditional branches, `SharedPreferences` keys, permissions, and async callbacks (must still invoke listeners to prevent frozen buttons).\n");
        } else {
            for (String s : cautionZones) md.append("- ").append(s).append('\n');
        }
        md.append("\n**3. High Crash-Risk Zones (Do NOT Break Signatures/Contracts)**\n");
        if (riskZones.isEmpty()) {
            if (isSmali) {
                md.append("- `.locals`/`.registers` counts, `:try_start`/`:try_end`/`.catch`, `<init>`/`<clinit>`, and `p0..pN` parameter order.\n");
            } else if (isXml) {
                md.append("- `android:id` (`@+id`), `android:name` class references, `<provider>` authorities, and `android:exported` on components with `<intent-filter>`.\n");
            } else {
                md.append("- `native` JNI signatures, reflection names, lifecycle `super.onX()` calls, and public method parameters.\n");
            }
        } else {
            for (String s : riskZones) md.append("- ").append(s).append('\n');
        }
        return md.toString().trim();
    }

    private static void appendApkFlowAndEditGuide(
            java.io.File apkFile,
            String query,
            io.github.ap_manager.util.nativecore.RustFastCore.ApkDexSummary dexSum,
            io.github.ap_manager.util.nativecore.RustFastCore.Elf16KbAuditResult elfRes,
            StringBuilder sb) {
        if (apkFile == null || sb == null) return;
        String manifestRaw = io.github.ap_manager.util.nativecore.RustFastCore.readManifestQuick(apkFile);

        String pkg = "";
        String minSdk = "";
        String targetSdk = "";
        String appClass = "";
        String launcher = "";
        String debuggable = "";
        String extractNative = "";
        String components = "";
        int missingExported = 0;
        java.util.List<String> sensitivePerms = new java.util.ArrayList<>();

        if (manifestRaw != null && !manifestRaw.isEmpty()) {
            for (String line : manifestRaw.split("\n")) {
                String t = line.trim();
                if (t.startsWith("PKG=")) pkg = t.substring(4).trim();
                else if (t.startsWith("MIN_SDK=")) minSdk = t.substring(8).trim();
                else if (t.startsWith("TARGET_SDK=")) targetSdk = t.substring(11).trim();
                else if (t.startsWith("APP_CLASS=")) appClass = t.substring(10).trim();
                else if (t.startsWith("LAUNCHER=")) launcher = t.substring(9).trim();
                else if (t.startsWith("DEBUGGABLE=")) debuggable = t.substring(11).trim();
                else if (t.startsWith("EXTRACT_NATIVE=")) extractNative = t.substring(15).trim();
                else if (t.startsWith("COMPONENTS=")) components = t.substring(11).trim();
                else if (t.startsWith("MISSING_EXPORTED=")) {
                    try { missingExported = Integer.parseInt(t.substring(17).trim()); } catch (NumberFormatException ignored) {}
                } else if (t.startsWith("PERM\t")) {
                    String p = t.substring(5).trim();
                    if (p.contains("LOCATION") || p.contains("PHONE") || p.contains("CAMERA")
                            || p.contains("RECORD_AUDIO") || p.contains("CONTACTS")
                            || p.contains("QUERY_ALL_PACKAGES") || p.contains("SYSTEM_ALERT_WINDOW")
                            || p.contains("REQUEST_INSTALL_PACKAGES")) {
                        sensitivePerms.add(p.replace("android.permission.", ""));
                    }
                }
            }
        }

        java.util.List<String> detectedSubsystems = new java.util.ArrayList<>();
        if (dexSum != null) {
            if (!dexSum.billingHints.isEmpty()) detectedSubsystems.add("Billing / Store Entitlements (" + dexSum.billingHints.size() + ")");
            if (!dexSum.adHints.isEmpty()) detectedSubsystems.add("Ad Mediation / Loaders (" + dexSum.adHints.size() + ")");
            if (!dexSum.drmIntegrityHints.isEmpty()) detectedSubsystems.add("DRM / Integrity Signals (" + dexSum.drmIntegrityHints.size() + ")");
            if (!dexSum.sslHints.isEmpty()) detectedSubsystems.add("TLS / Certificate Pinning (" + dexSum.sslHints.size() + ")");
            if (!dexSum.tamperHints.isEmpty()) detectedSubsystems.add("Environment / Tamper Checks (" + dexSum.tamperHints.size() + ")");
        }

        sb.append("### Execution Flow & Entry Map\n");
        sb.append("1. **Process Boot (`Application`)**: `")
                .append(appClass.isEmpty() ? "(default android.app.Application)" : appClass)
                .append("` runs `attachBaseContext()` -> `onCreate()` before UI launches.\n");
        sb.append("2. **Launcher UI Entry**: `")
                .append(launcher.isEmpty() ? "(no explicit MAIN/LAUNCHER found in manifest)" : launcher)
                .append("` (`onCreate()` -> Intent routing / ViewModel / Navigation).\n");
        if (!components.isEmpty()) {
            sb.append("3. **Manifest Component Graph**: `").append(components).append('`');
            if (!minSdk.isEmpty() || !targetSdk.isEmpty()) {
                sb.append(" | SDK `").append(minSdk.isEmpty() ? "?" : minSdk)
                        .append(" -> ").append(targetSdk.isEmpty() ? "?" : targetSdk).append('`');
            }
            sb.append('\n');
        }
        if (!detectedSubsystems.isEmpty()) {
            sb.append("4. **Detected Controllers / SDKs**: ")
                    .append(String.join(", ", detectedSubsystems)).append('\n');
        }
        if (!sensitivePerms.isEmpty()) {
            int cap = Math.min(6, sensitivePerms.size());
            sb.append("5. **Privacy-Sensitive Permissions (").append(sensitivePerms.size()).append(")**: `")
                    .append(String.join("`, `", sensitivePerms.subList(0, cap)))
                    .append(sensitivePerms.size() > cap ? ", ..." : "").append("`\n");
        }
        sb.append('\n');

        sb.append("### Where & How Safe Edits Can Be Made (Crash-Free Guide)\n");
        if (missingExported > 0) {
            sb.append("- **Manifest Exported Risk**: Found `").append(missingExported)
                    .append("` component(s) with `<intent-filter>` missing `android:exported`. Run **Performance & Stability Fixer** (auto-sets `exported` safely for activities/widgets/receivers).\n");
        }
        if ("false".equalsIgnoreCase(extractNative) || "0".equals(extractNative)
                || (elfRes != null && !elfRes.failed.isEmpty())) {
            sb.append("- **Native `.so` Alignment**: Keep `arm64-v8a` / `armeabi-v7a` intact and run **Native 16KB Check** before slimming ABIs so `UnsatisfiedLinkError` does not occur.\n");
        }
        if (!"true".equalsIgnoreCase(debuggable) && !"-1".equals(debuggable)) {
            sb.append("- **Safe Smali / DEX Edits**: Open DEX -> **DEX+ / Smali Editor**. Leaf getters (`const/4 v0, 0x1` or `return-void`), string resources (`res/values*/strings.xml`), and UI colors are low-risk. ")
                    .append("Keep register counts (`.locals`), `p0` (`this`), `<init>`, `<clinit>`, and `super.onX()` intact to prevent `VerifyError` or startup crashes.\n");
        } else {
            sb.append("- **Debuggable Build**: Supports inspection cleanly; preserve `.locals`, `<init>`, and `<clinit>` when modifying Smali.\n");
        }
        sb.append("- **One-Tap Built-in Safe Tools for `")
                .append(pkg.isEmpty() ? apkFile.getName() : pkg)
                .append("`**: Use **Compat Patcher** (SDK window tweaks), **Performance & Stability Fixer** (DEX debug trim + Manifest fix + ZipAlign), **Permission Privacy Guard** (safe proxy hooks), **Telemetry Sanitizer** (safe endpoint cleanup), and **Re-align & Re-sign** after any edit.\n");
        if (query != null && (query.contains("crash") || query.contains("fix") || query.contains("opt"))) {
            sb.append("- **If App Crashes After Editing**: Verify `APK Signer` completed cleanly, check `Logcat` / **Crash Inspector**, ensure `Deep Optimizer` kept reflection/JNI roots, and never remove `.so` files for the device ABI.\n");
        }
        sb.append('\n');
    }

    /**
     * Universal Offline AI entrypoint for ANY file or directory — both outside an APK
     * (logs, XML, JSON, Smali, Java/Kotlin, DEX, SO, APK, folders) and extracted entries
     * opened from inside an APK/ZIP archive.
     */
    public static String explainAnyFileOffline(
            java.io.File targetFile,
            String question,
            java.io.File parentArchive,
            String archiveEntryPath) {
        if (targetFile == null || !targetFile.exists()) {
            return "## Offline AI File Inspector\n\nTarget file is missing or unreadable.";
        }
        if (targetFile.isDirectory()) {
            return summarizeFolderOffline(targetFile, question);
        }
        String lowerName = targetFile.getName().toLowerCase(Locale.ROOT);
        if (lowerName.endsWith(".apk")) {
            return answerApkQuestionOffline(targetFile, question);
        }

        byte[] header = new byte[16];
        int headerRead = 0;
        try (java.io.FileInputStream fis = new java.io.FileInputStream(targetFile)) {
            headerRead = fis.read(header);
        } catch (Exception e) {
            return "## Offline AI Error\n\nUnable to read `" + targetFile.getName() + "`: " + e.getMessage();
        }

        StringBuilder prefix = new StringBuilder();
        if (parentArchive != null && archiveEntryPath != null && !archiveEntryPath.isEmpty()) {
            prefix.append("**Archive Entry:** `").append(parentArchive.getName())
                    .append(" -> ").append(archiveEntryPath).append("`\n");
        } else {
            prefix.append("**File:** `").append(targetFile.getName())
                    .append("` (").append(Math.max(1L, targetFile.length() / 1024L)).append(" KB)\n\n");
        }

        boolean isElf = headerRead >= 4 && header[0] == 0x7F && header[1] == 'E' && header[2] == 'L' && header[3] == 'F';
        boolean isDex = headerRead >= 4 && header[0] == 'd' && header[1] == 'e' && header[2] == 'x' && header[3] == '\n';
        boolean isZip = headerRead >= 4 && header[0] == 'P' && header[1] == 'K' && header[2] == 3 && header[3] == 4;
        boolean isAxml = headerRead >= 4 && header[0] == 0x03 && header[1] == 0x00 && header[2] == 0x08 && header[3] == 0x00;

        String body;
        if (isDex || lowerName.endsWith(".dex")) {
            body = summarizeBinaryStringsOffline(targetFile, "Dalvik DEX Bytecode", question);
        } else if (isElf || lowerName.endsWith(".so")) {
            String abiHint = (headerRead >= 5 && header[4] == 2) ? "ELF64 (64-bit)" : "ELF32 (32-bit)";
            body = summarizeBinaryStringsOffline(targetFile, "Native Library (" + abiHint + ")", question);
        } else if (isAxml) {
            body = summarizeBinaryStringsOffline(targetFile, "Compiled Android Binary XML (AXML)", question);
        } else if (isZip && (lowerName.endsWith(".apks") || lowerName.endsWith(".xapk") || lowerName.endsWith(".apkm") || lowerName.endsWith(".zip") || lowerName.endsWith(".jar"))) {
            body = "## Offline AI Archive Summary\n\n- Archive: `" + targetFile.getName()
                    + "`\n- Open this archive in AP Manager pane to inspect individual entries, or run **APK Tools / Split Merger** if it is an APKS/XAPK bundle.";
        } else {
            String text = readBoundedTextFile(targetFile, 65536);
            if (question != null && !question.trim().isEmpty()) {
                body = answerOfflineQuestion(question, text);
            } else {
                String flow = explainCodeAndEditSafety(text, targetFile.getName());
                String diag = diagnoseOfflineInput(text);
                body = flow + "\n\n" + diag;
            }
        }

        if (parentArchive != null && parentArchive.isFile()
                && parentArchive.getName().toLowerCase(Locale.ROOT).endsWith(".apk")
                && question != null && !question.trim().isEmpty()) {
            body = body + "\n\n---\n\n" + answerApkQuestionOffline(parentArchive, question);
        }
        return prefix + body;
    }

    public static String readBoundedTextFile(java.io.File file, int maxBytes) {
        if (file == null || !file.isFile()) return "";
        int cap = Math.max(2048, maxBytes);
        byte[] buf = new byte[(int) Math.min(cap, file.length())];
        try (java.io.FileInputStream fis = new java.io.FileInputStream(file)) {
            int off = 0;
            while (off < buf.length) {
                int r = fis.read(buf, off, buf.length - off);
                if (r <= 0) break;
                off += r;
            }
            return new String(buf, 0, off, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    private static String summarizeBinaryStringsOffline(java.io.File file, String kindLabel, String question) {
        StringBuilder sb = new StringBuilder();
        sb.append("## Offline AI Binary Inspector (`").append(kindLabel).append("`)\n\n");
        int maxScan = (int) Math.min(file.length(), 1024L * 1024L);
        byte[] raw = new byte[maxScan];
        int read = 0;
        try (java.io.FileInputStream fis = new java.io.FileInputStream(file)) {
            while (read < maxScan) {
                int r = fis.read(raw, read, maxScan - read);
                if (r <= 0) break;
                read += r;
            }
        } catch (Exception e) {
            return sb.append("Read failed: ").append(e.getMessage()).toString();
        }

        String qLower = question == null ? "" : question.toLowerCase(Locale.ROOT).trim();
        java.util.List<String> interesting = new java.util.ArrayList<>();
        java.util.List<String> queryHits = new java.util.ArrayList<>();
        StringBuilder tok = new StringBuilder();
        for (int i = 0; i < read; i++) {
            int ch = raw[i] & 0xFF;
            if (ch >= 32 && ch <= 126) {
                tok.append((char) ch);
            } else {
                if (tok.length() >= 5) {
                    String s = tok.toString();
                    String sl = s.toLowerCase(Locale.ROOT);
                    if (!qLower.isEmpty() && sl.contains(qLower) && queryHits.size() < 24) {
                        queryHits.add(shortenLine(s));
                    } else if (interesting.size() < 24 && (s.contains("Java_") || s.contains("JNI_")
                            || s.startsWith("http") || s.startsWith("L") && s.contains("/")
                            || sl.contains("billing") || sl.contains("pairip") || sl.contains("ssl")
                            || sl.contains("location") || sl.contains("firebase"))) {
                        interesting.add(shortenLine(s));
                    }
                }
                tok.setLength(0);
            }
        }
        sb.append("- **Scanned Window:** ").append(read / 1024).append(" KB\n\n");
        if (!queryHits.isEmpty()) {
            sb.append("### Matches for `").append(question).append("`\n```\n");
            for (String h : queryHits) sb.append(h).append('\n');
            sb.append("```\n\n");
        }
        if (!interesting.isEmpty()) {
            sb.append("### Key Symbols / Endpoints / Signals\n```\n");
            for (String h : interesting) sb.append(h).append('\n');
            sb.append("```\n");
        } else if (queryHits.isEmpty()) {
            sb.append("> Open in **HEX Editor**, **ARM64 Disassembler**, or **DEX+ Editor** for deeper instruction-level inspection.");
        }
        return sb.toString().trim();
    }

    private static String summarizeFolderOffline(java.io.File dir, String question) {
        java.io.File[] children = dir.listFiles();
        int files = 0;
        int dirs = 0;
        int apks = 0;
        int dex = 0;
        int xml = 0;
        int smali = 0;
        int so = 0;
        java.util.List<String> qMatches = new java.util.ArrayList<>();
        String qLower = question == null ? "" : question.trim().toLowerCase(Locale.ROOT);
        if (children != null) {
            for (java.io.File c : children) {
                if (c.isDirectory()) {
                    dirs++;
                } else {
                    files++;
                    String n = c.getName().toLowerCase(Locale.ROOT);
                    if (n.endsWith(".apk")) apks++;
                    else if (n.endsWith(".dex")) dex++;
                    else if (n.endsWith(".xml")) xml++;
                    else if (n.endsWith(".smali")) smali++;
                    else if (n.endsWith(".so")) so++;
                }
                if (!qLower.isEmpty() && c.getName().toLowerCase(Locale.ROOT).contains(qLower) && qMatches.size() < 20) {
                    qMatches.add(c.getName());
                }
            }
        }
        StringBuilder sb = new StringBuilder("## Offline AI Folder Overview\n\n");
        sb.append("- **Path:** `").append(dir.getAbsolutePath()).append("`\n");
        sb.append("- **Contents:** ").append(files).append(" files, ").append(dirs).append(" folders");
        if (apks + dex + xml + smali + so > 0) {
            sb.append(" (APKs=").append(apks).append(", DEX=").append(dex)
                    .append(", XML=").append(xml).append(", Smali=").append(smali).append(", SO=").append(so).append(')');
        }
        sb.append('\n');
        if (!qMatches.isEmpty()) {
            sb.append("\n### Matching Items\n```\n");
            for (String m : qMatches) sb.append(m).append('\n');
            sb.append("```\n");
        }
        return sb.toString().trim();
    }

    /**
     * Suggests the best built-in safe AP Manager tool ID for a user question so UI dialogs can
     * trigger it with one click (performance, compatibility, privacy, telemetry, flow, SDK map, 16KB ELF).
     */
    public static String detectRecommendedSafeAction(String question) {
        if (question == null || question.trim().isEmpty()) return "";
        String q = question.toLowerCase(Locale.ROOT);
        if (q.contains("compat") || q.contains("android 5") || q.contains("android 7")
                || q.contains("android 15") || q.contains("android 16") || q.contains("android 17")
                || q.contains("minsdk") || q.contains("targetsdk")) {
            return "COMPAT_PATCH";
        }
        if (q.contains("perf") || q.contains("slow") || q.contains("lag")
                || q.contains("optimize") || q.contains("crash") || q.contains("exported") || q.contains("align")) {
            return "PERF_FIX";
        }
        if (q.contains("telemetry") || q.contains("track") || q.contains("analytics") || q.contains("firebase")) {
            return "TELEMETRY_CLEAN";
        }
        if (q.contains("privacy") || q.contains("location") || q.contains("perm") || q.contains("gps")) {
            return "PRIVACY_GUARD";
        }
        if (q.contains("flow") || q.contains("entry") || q.contains("boot") || q.contains("launch")) {
            return "APK_FLOW";
        }
        if (q.contains("16kb") || q.contains("bloat") || q.contains("elf") || q.contains(".so")) {
            return "BLOAT_16KB";
        }
        if (q.contains("sdk") || q.contains("billing") || q.contains("control") || q.contains("map")) {
            return "SDK_MAP";
        }
        return "";
    }

    private static String extractMatchingLines(String code, String... needles) {
        if (code == null || code.isEmpty() || needles == null || needles.length == 0) return "";
        String[] lines = code.split("\n", -1);
        StringBuilder out = new StringBuilder();
        int limit = Math.min(lines.length, 5000);
        int hits = 0;
        for (int i = 0; i < limit && hits < 24; i++) {
            String t = lines[i].trim();
            if (t.isEmpty()) continue;
            String low = t.toLowerCase(Locale.ROOT);
            for (String n : needles) {
                if (low.contains(n)) {
                    out.append("L").append(i + 1).append(": ").append(shortenLine(t)).append('\n');
                    hits++;
                    break;
                }
            }
        }
        return out.toString().trim();
    }

    private static String shortenLine(String s) {
        if (s == null) return "";
        return s.length() <= 92 ? s : s.substring(0, 89) + "...";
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
