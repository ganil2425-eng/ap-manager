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
            this.category = category;
            this.confidence = confidence;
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

            String lowerName = methodName.toLowerCase(Locale.ROOT);
            String lowerBody = body.toLowerCase(Locale.ROOT);

            // 1. SSL Pinning / TrustManager / CertificatePinner
            if (isSslPinningTarget(lowerName, lowerBody, returnType)) {
                String replacement = "Z".equals(returnType)
                        ? "    .locals 1\n    const/4 v0, 0x1\n    return v0"
                        : "    .locals 0\n    return-void";
                results.add(new Suggestion(
                        "SSL Pinning",
                        "HIGH",
                        fullHeader,
                        methodName,
                        returnType,
                        "Certificate/hostname/pinning verification routine detected",
                        "Z".equals(returnType) ? "Bypass check (return true)" : "Bypass pinning (return-void)",
                        replacement,
                        m.start(),
                        m.end()));
                continue;
            }

            // 2. Root / Frida / Emulator / Signature / Debugger Detection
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
                results.add(new Suggestion(
                        "Anti-Tamper / Root / Frida",
                        "HIGH",
                        fullHeader,
                        methodName,
                        returnType,
                        "Detects root, debugger, Frida/Xposed, emulator, or signature check",
                        action,
                        replacement,
                        m.start(),
                        m.end()));
                continue;
            }

            // 3. Premium / Pro / VIP / Billing / License Check
            if (isPremiumCheckTarget(lowerName, lowerBody, returnType)) {
                String replacement;
                String action;
                if ("Z".equals(returnType)) {
                    replacement = "    .locals 1\n    const/4 v0, 0x1\n    return v0";
                    action = "Unlock feature (force return true)";
                } else if ("I".equals(returnType)) {
                    boolean isBillingCode = lowerName.contains("responsecode") || lowerBody.contains("billing");
                    int val = isBillingCode ? 0 : 1;
                    replacement = "    .locals 1\n    const/4 v0, 0x" + val + "\n    return v0";
                    action = isBillingCode ? "Force Billing OK (return 0)" : "Unlock feature (force return 1)";
                } else if ("V".equals(returnType)) {
                    replacement = "    .locals 0\n    return-void";
                    action = "Skip license failure handler (return-void)";
                } else {
                    continue;
                }
                results.add(new Suggestion(
                        "Premium / License",
                        "MEDIUM",
                        fullHeader,
                        methodName,
                        returnType,
                        "Entitlement, subscription, license, or billing response check",
                        action,
                        replacement,
                        m.start(),
                        m.end()));
                continue;
            }

            // 4. Ads / Force Update Blockers
            if (isAdOrUpdateTarget(lowerName, lowerBody, returnType)) {
                String replacement = "Z".equals(returnType)
                        ? "    .locals 1\n    const/4 v0, 0x0\n    return v0"
                        : "    .locals 0\n    return-void";
                results.add(new Suggestion(
                        "Ads / Update Blocker",
                        "MEDIUM",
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
        if (!"V".equals(ret) && !"Z".equals(ret)) return false;
        return "checkservertrusted".equals(lowerName)
                || "checkclienttrusted".equals(lowerName)
                || (lowerName.equals("verify") && lowerBody.contains("ssl"))
                || lowerBody.contains("certificatepinner")
                || lowerBody.contains("x509trustmanager")
                || lowerBody.contains("sslpeerunverifiedexception")
                || lowerBody.contains("trustkit");
    }

    private static boolean isSecurityCheckTarget(String lowerName, String lowerBody, String ret) {
        if (!"Z".equals(ret) && !"V".equals(ret) && !"I".equals(ret)) return false;
        boolean nameHit = lowerName.contains("isrooted") || lowerName.contains("checkroot")
                || lowerName.contains("detectroot") || lowerName.contains("isemulator")
                || lowerName.contains("isdebug") || lowerName.contains("detectfrida")
                || lowerName.contains("checksignature") || lowerName.contains("verifysignature")
                || lowerName.contains("isxposed") || lowerName.contains("checktamper");
        boolean bodyHit = lowerBody.contains("/system/bin/su")
                || lowerBody.contains("com.topjohnwu.magisk")
                || lowerBody.contains("re.frida.server")
                || lowerBody.contains("xposedbridge")
                || lowerBody.contains("isdebuggerconnected")
                || lowerBody.contains("tracerpid")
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
                || (lowerBody.contains("billingclient") && lowerName.contains("responsecode"));
    }

    private static boolean isAdOrUpdateTarget(String lowerName, String lowerBody, String ret) {
        if (!"Z".equals(ret) && !"V".equals(ret)) return false;
        return lowerName.equals("loadad") || lowerName.equals("showad")
                || lowerName.contains("showinterstitial") || lowerName.contains("showrewarded")
                || lowerName.contains("forceupdate") || lowerName.contains("checkupdate")
                || (lowerName.contains("show") && lowerBody.contains("gms/ads"));
    }
}
