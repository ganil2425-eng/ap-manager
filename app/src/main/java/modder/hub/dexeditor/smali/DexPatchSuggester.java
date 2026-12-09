package modder.hub.dexeditor.smali;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Offline smart patch suggestion engine for Smali/Java classes.
 * Scans method signatures, strings, and API calls to detect Pro/License checks,
 * Root/Frida/Tamper detections, SSL pinning, and Ad/Update blockers with exact diffs.
 */
public final class DexPatchSuggester {

    public static final class Suggestion {
        public final String category;
        public final String confidence;
        public final String safetyBadge;
        public final String safetyNote;
        public final String methodHeader;
        public final String methodName;
        public final String returnType;
        public final String reason;
        public final String actionLabel;
        public final String suggestedSmaliBody;
        public final int startIndex;
        public final int endIndex;

        Suggestion(String category, String confidence, String methodHeader, String methodName,
                   String returnType, String reason, String actionLabel, String suggestedSmaliBody,
                   int startIndex, int endIndex) {
            this(category, confidence, "SAFE", "Safe local check target.", methodHeader, methodName,
                    returnType, reason, actionLabel, suggestedSmaliBody, startIndex, endIndex);
        }

        Suggestion(String category, String confidence, String safetyBadge, String safetyNote,
                   String methodHeader, String methodName, String returnType, String reason,
                   String actionLabel, String suggestedSmaliBody, int startIndex, int endIndex) {
            this.category = category;
            this.confidence = confidence;
            this.safetyBadge = safetyBadge;
            this.safetyNote = safetyNote;
            this.methodHeader = methodHeader;
            this.methodName = methodName;
            this.returnType = returnType;
            this.reason = reason;
            this.actionLabel = actionLabel;
            this.suggestedSmaliBody = suggestedSmaliBody;
            this.startIndex = startIndex;
            this.endIndex = endIndex;
        }
    }

    private static final Pattern METHOD_BLOCK = Pattern.compile(
            "(?s)(\\.method\\s+([^\\r\\n]+))\\r?\\n(.*?)\\.end method");

    private DexPatchSuggester() {}

    public static List<Suggestion> analyzeSmali(String smaliCode) {
        List<Suggestion> results = new ArrayList<>();
        if (smaliCode == null || smaliCode.isEmpty()) return results;

        Matcher m = METHOD_BLOCK.matcher(smaliCode);
        while (m.find()) {
            String fullHeader = m.group(1);
            String sigPart = m.group(2).trim();
            String body = m.group(3);
            int paren = sigPart.indexOf('(');
            int closeParen = sigPart.indexOf(')', Math.max(0, paren));
            if (paren < 0 || closeParen < paren) continue;

            int spBeforeName = sigPart.lastIndexOf(' ', paren);
            String methodName = spBeforeName >= 0
                    ? sigPart.substring(spBeforeName + 1, paren)
                    : sigPart.substring(0, paren);
            String returnType = sigPart.substring(closeParen + 1).trim();
            if ("<init>".equals(methodName) || "<clinit>".equals(methodName)) continue;
            if (fullHeader.contains(" abstract ") || fullHeader.contains(" native ")) continue;

            String lowerName = methodName.toLowerCase(Locale.ROOT);
            String lowerBody = body.toLowerCase(Locale.ROOT);
            if (isLifecycleOrFrameworkMethod(lowerName)) continue;

            // 1. SSL Pinning / TrustManager / CertificatePinner / WebView SSL
            if (isSslPinningTarget(lowerName, lowerBody, returnType)) {
                String replacement;
                String action;
                if ("[Ljava/security/cert/X509Certificate;".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x0\n    new-array v0, v0, [Ljava/security/cert/X509Certificate;\n    return-object v0";
                    action = "Return empty X509Certificate[0]";
                } else if ("Z".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x1\n    return v0";
                    action = "Bypass check (return true)";
                } else {
                    replacement = "    .locals 0\n    return-void";
                    action = "Bypass pinning (return-void)";
                }
                results.add(new Suggestion(
                        "SSL Pinning",
                        "HIGH",
                        "SAFE",
                        "Dedicated TLS/SSL pinning callback. Safe for local debugging; remember to revert before release.",
                        fullHeader,
                        methodName,
                        returnType,
                        "Certificate/hostname/pinning verification routine detected",
                        action,
                        replacement,
                        m.start(),
                        m.end()));
                continue;
            }

            // 2. Signature / Integrity / PairIP / Play Integrity Checks
            if (isSignatureOrIntegrityTarget(lowerName, lowerBody, returnType)) {
                String replacement;
                String action;
                if ("Z".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x1\n    return v0";
                    action = "Pass signature/integrity check (return true)";
                } else if ("I".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x0\n    return v0";
                    action = "Force SIGNATURE_MATCH / OK (return 0)";
                } else if ("V".equals(returnType)) {
                    replacement = "    .locals 0\n    return-void";
                    action = "Stub integrity check (return-void)";
                } else {
                    continue;
                }
                results.add(new Suggestion(
                        "Integrity / Signature",
                        "HIGH",
                        "CAUTION",
                        "Also run APK Signature Kill (or Auto PairIP Remove) if libpairipcore.so / native integrity checks exist, otherwise native code will still detect tampering.",
                        fullHeader,
                        methodName,
                        returnType,
                        "APK signature, PairIP, or Play Integrity check detected",
                        action,
                        replacement,
                        m.start(),
                        m.end()));
                continue;
            }

            // 3. Root / Frida / Emulator / Debugger / VPN Detection
            if (isSecurityCheckTarget(lowerName, lowerBody, returnType)) {
                String replacement;
                String action;
                if ("Z".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x0\n    return v0";
                    action = "Neutralize check (return false)";
                } else if ("I".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x0\n    return v0";
                    action = "Neutralize check (return 0)";
                } else if ("V".equals(returnType)) {
                    replacement = "    .locals 0\n    return-void";
                    action = "Stub security check (return-void)";
                } else {
                    continue;
                }
                boolean hasSideEffects = lowerBody.contains("iput") || lowerBody.contains("sput");
                results.add(new Suggestion(
                        "Anti-Tamper / Root / Frida",
                        "HIGH",
                        hasSideEffects ? "CAUTION" : "SAFE",
                        hasSideEffects
                                ? "Method writes fields (iput/sput). Verify dependent fields aren't left uninitialized before full stubbing."
                                : "Pure boolean/int environment check; safe to return clean false/0.",
                        fullHeader,
                        methodName,
                        returnType,
                        "Detects root, debugger, Frida/Xposed, VPN, emulator, or dev mode",
                        action,
                        replacement,
                        m.start(),
                        m.end()));
                continue;
            }

            // 4. Premium / Pro / VIP / Billing / License Check
            if (isPremiumCheckTarget(lowerName, lowerBody, returnType)) {
                String replacement;
                String action;
                if ("Z".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x1\n    return v0";
                    action = "Force true (entitlement enabled)";
                } else if ("I".equals(returnType)) {
                    boolean isBillingCode = lowerName.contains("responsecode") || lowerBody.contains("billing")
                            || lowerName.contains("purchasestate");
                    int val = lowerName.contains("purchasestate") ? 1 : (isBillingCode ? 0 : 1);
                    replacement = "    .locals 1\n    const/4 v0, 0x" + val + "\n    return v0";
                    action = val == 0 ? "Force Billing OK (return 0)" : "Force valid state (return 1)";
                } else if ("V".equals(returnType)) {
                    replacement = "    .locals 0\n    return-void";
                    action = "Skip license failure handler (return-void)";
                } else {
                    continue;
                }
                boolean hasNetwork = lowerBody.contains("http") || lowerBody.contains("retrofit") || lowerBody.contains("okhttp");
                results.add(new Suggestion(
                        "Entitlement / Billing",
                        hasNetwork ? "LOW" : "MEDIUM",
                        hasNetwork ? "CAUTION" : "SAFE",
                        hasNetwork
                                ? "Contains network/HTTP calls — server-side validation may still enforce checks or return errors if skipped."
                                : "Local client flag/state check.",
                        fullHeader,
                        methodName,
                        returnType,
                        "Entitlement, subscription, license, or billing state check",
                        action,
                        replacement,
                        m.start(),
                        m.end()));
                continue;
            }

            // 5. Ads / Force Update Blockers
            if (isAdOrUpdateTarget(lowerName, lowerBody, returnType)) {
                String replacement = "Z".equals(returnType)
                        ? "    .locals 1\n    const/4 v0, 0x0\n    return v0"
                        : "    .locals 0\n    return-void";
                results.add(new Suggestion(
                        "Ads / Update Blocker",
                        "MEDIUM",
                        "SAFE",
                        "Ad/Update helper routine. Safe to stub unless an Ad callback listener is required by a reward gate.",
                        fullHeader,
                        methodName,
                        returnType,
                        "Ad loading/display or forced app-update prompt detected",
                        "Z".equals(returnType) ? "Disable (return false)" : "Stub out (return-void)",
                        replacement,
                        m.start(),
                        m.end()));
            }
        }
        return results;
    }

    /**
     * Applies multiple non-overlapping suggestions safely from bottom-to-top so indices stay valid.
     */
    /**
     * Generates a clear mistake-prevention guide telling the user WHERE to patch
     * and WHERE NOT to patch inside the current class.
     */
    public static String buildWhereToPatchGuide(String smaliCode) {
        if (smaliCode == null || smaliCode.isEmpty()) {
            return "No Smali code loaded.";
        }
        List<Suggestion> safeHits = analyzeSmali(smaliCode);
        List<String> doList = new ArrayList<>();
        List<String> avoidList = new ArrayList<>();

        for (Suggestion s : safeHits) {
            doList.add("[" + s.safetyBadge + "] " + s.methodName + "() (" + s.category + ") -> " + s.actionLabel + "\n   Note: " + s.safetyNote);
        }

        Matcher m = METHOD_BLOCK.matcher(smaliCode);
        while (m.find()) {
            String fullHeader = m.group(1);
            String sigPart = m.group(2).trim();
            String body = m.group(3);
            int paren = sigPart.indexOf('(');
            if (paren < 0) continue;
            int sp = sigPart.lastIndexOf(' ', paren);
            String name = sp >= 0 ? sigPart.substring(sp + 1, paren) : sigPart.substring(0, paren);
            String lowerName = name.toLowerCase(Locale.ROOT);
            String lowerBody = body.toLowerCase(Locale.ROOT);

            if ("<init>".equals(name) || "<clinit>".equals(name)) {
                avoidList.add("[AVOID] " + name + ": Constructor / static initializer — stubbing causes NullPointerException.");
            } else if (fullHeader.contains(" native ")) {
                avoidList.add("[NATIVE] " + name + "(): JNI native method — cannot be patched in DEX; open .so in ARM64 Disassembler or hook with Frida.");
            } else if (isLifecycleOrFrameworkMethod(lowerName)) {
                avoidList.add("[AVOID] " + name + "(): Android lifecycle/framework method — stubbing breaks UI/app startup; patch the called helper method inside it instead.");
            } else if (lowerBody.contains("javax/crypto/cipher") || lowerBody.contains("secretkeyspec") || lowerBody.contains("keystore")) {
                avoidList.add("[DO NOT BLINDLY STUB] " + name + "(): Core cryptography / KeyStore routine — stubbing corrupts data/API payloads.");
            } else if (avoidList.size() < 12 && lowerBody.contains("iput") && !isPremiumCheckTarget(lowerName, lowerBody, "Z")) {
                if (lowerName.length() <= 2) {
                    avoidList.add("[CAUTION] " + name + "(): Short obfuscated method mutating fields (`iput`) — inspect callers first before modifying.");
                }
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("=== WHERE TO PATCH (SAFE TARGETS) ===\n");
        if (doList.isEmpty()) {
            sb.append(" • No automatic patch targets matched in this class.\n");
        } else {
            for (String item : doList) sb.append(" • ").append(item).append("\n");
        }
        sb.append("\n=== WHERE NOT TO PATCH (MISTAKE PREVENTION) ===\n");
        if (avoidList.isEmpty()) {
            sb.append(" • No high-risk constructors/native/crypto traps flagged.\n");
        } else {
            int max = Math.min(12, avoidList.size());
            for (int i = 0; i < max; i++) sb.append(" • ").append(avoidList.get(i)).append("\n");
        }
        return sb.toString().trim();
    }

    private static boolean isLifecycleOrFrameworkMethod(String lowerName) {
        return "oncreate".equals(lowerName) || "onstart".equals(lowerName) || "onresume".equals(lowerName)
                || "onpause".equals(lowerName) || "onstop".equals(lowerName) || "ondestroy".equals(lowerName)
                || "attachbasecontext".equals(lowerName) || "onclick".equals(lowerName)
                || "tostring".equals(lowerName) || "hashcode".equals(lowerName) || "equals".equals(lowerName)
                || "run".equals(lowerName) || "call".equals(lowerName) || "doinbackground".equals(lowerName);
    }

    public static String applySuggestions(String smaliCode, List<Suggestion> selected) {
        if (smaliCode == null || selected == null || selected.isEmpty()) return smaliCode;
        List<Suggestion> sorted = new ArrayList<>(selected);
        sorted.sort((a, b) -> Integer.compare(b.startIndex, a.startIndex));
        String working = smaliCode;
        int prevStart = Integer.MAX_VALUE;
        for (Suggestion s : sorted) {
            if (s == null || s.endIndex > prevStart) continue;
            working = applySuggestion(working, s);
            prevStart = s.startIndex;
        }
        return working;
    }

    public static String applySuggestion(String smaliCode, Suggestion suggestion) {
        if (smaliCode == null || suggestion == null) return smaliCode;
        if (suggestion.startIndex < 0 || suggestion.endIndex > smaliCode.length()) return smaliCode;
        String replacementBlock = suggestion.methodHeader + "\n"
                + suggestion.suggestedSmaliBody + "\n.end method";
        return smaliCode.substring(0, suggestion.startIndex)
                + replacementBlock
                + smaliCode.substring(suggestion.endIndex);
    }

    private static boolean isSslPinningTarget(String lowerName, String lowerBody, String ret) {
        if ("[Ljava/security/cert/X509Certificate;".equals(ret)
                && ("getacceptedissuers".equals(lowerName) || lowerBody.contains("x509trustmanager"))) {
            return true;
        }
        if (!"V".equals(ret) && !"Z".equals(ret)) return false;
        return "checkservertrusted".equals(lowerName)
                || "checkclienttrusted".equals(lowerName)
                || "onreceivedsslerror".equals(lowerName)
                || (lowerName.equals("verify") && (lowerBody.contains("ssl") || lowerBody.contains("hostnameverifier")))
                || (lowerBody.contains("certificatepinner") && lowerBody.contains("check"))
                || lowerBody.contains("trustmanagerimpl")
                || lowerBody.contains("sslpeerunverifiedexception")
                || lowerBody.contains("trustkit");
    }

    private static boolean isSignatureOrIntegrityTarget(String lowerName, String lowerBody, String ret) {
        if (!"V".equals(ret) && !"Z".equals(ret) && !"I".equals(ret)) return false;
        boolean nameHit = lowerName.contains("checksignature") || lowerName.contains("verifysignature")
                || lowerName.contains("verifyintegrity") || lowerName.contains("checkintegrity")
                || lowerName.contains("initializelicensecheck");
        boolean bodyHit = lowerBody.contains("com/pairip/signaturecheck")
                || lowerBody.contains("com/pairip/licenseclient")
                || lowerBody.contains("get_signing_certificates")
                || lowerBody.contains("checksignatures(")
                || (lowerBody.contains("signinginfo") && lowerBody.contains("messagedigest"))
                || (lowerBody.contains("packagemanager") && lowerBody.contains("0x40") && lowerBody.contains("digest"));
        return nameHit || bodyHit;
    }

    private static boolean isSecurityCheckTarget(String lowerName, String lowerBody, String ret) {
        if (!"Z".equals(ret) && !"V".equals(ret) && !"I".equals(ret)) return false;
        boolean nameHit = lowerName.contains("isrooted") || lowerName.contains("checkroot")
                || lowerName.contains("detectroot") || lowerName.contains("isdevicerooted")
                || lowerName.contains("isemulator") || lowerName.contains("checkemulator")
                || lowerName.contains("isdebug") || lowerName.contains("detectfrida")
                || lowerName.contains("isfrida") || lowerName.contains("isxposed")
                || lowerName.contains("checktamper") || lowerName.contains("isvpnactive");
        boolean bodyHit = lowerBody.contains("/system/bin/su")
                || lowerBody.contains("/sbin/su")
                || lowerBody.contains("com.topjohnwu.magisk")
                || lowerBody.contains("re.frida.server")
                || lowerBody.contains("27042")
                || lowerBody.contains("xposedbridge")
                || lowerBody.contains("lsposed")
                || lowerBody.contains("isdebuggerconnected")
                || lowerBody.contains("tracerpid")
                || lowerBody.contains("development_settings_enabled")
                || lowerBody.contains("\"tun0\"")
                || lowerBody.contains("test-keys");
        return nameHit || bodyHit;
    }

    private static boolean isPremiumCheckTarget(String lowerName, String lowerBody, String ret) {
        if (!"Z".equals(ret) && !"I".equals(ret) && !"V".equals(ret)) return false;
        return lowerName.contains("ispro") || lowerName.contains("ispremium")
                || lowerName.contains("isvip") || lowerName.contains("issubscribed")
                || lowerName.contains("haspremium") || lowerName.contains("haspro")
                || lowerName.contains("isunlocked") || lowerName.contains("islicensed")
                || lowerName.contains("checklicense") || lowerName.contains("verifypurchase")
                || lowerName.contains("ispurchased") || lowerName.contains("ispaid")
                || (lowerBody.contains("billingclient") && (lowerName.contains("responsecode") || lowerName.contains("purchasestate")))
                || lowerBody.contains("\"is_pro\"")
                || lowerBody.contains("\"is_premium\"")
                || lowerBody.contains("\"ads_removed\"");
    }

    private static boolean isAdOrUpdateTarget(String lowerName, String lowerBody, String ret) {
        if (!"Z".equals(ret) && !"V".equals(ret)) return false;
        return lowerName.equals("loadad") || lowerName.equals("showad")
                || lowerName.contains("showinterstitial") || lowerName.contains("showrewarded")
                || lowerName.contains("forceupdate") || lowerName.contains("checkupdate")
                || (lowerName.contains("show") && (lowerBody.contains("gms/ads")
                        || lowerBody.contains("applovin") || lowerBody.contains("unity3d/ads")));
    }
}
