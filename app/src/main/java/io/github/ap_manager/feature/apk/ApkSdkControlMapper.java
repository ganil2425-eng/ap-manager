package io.github.ap_manager.feature.apk;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.apmanager.app.R;
import io.github.ap_manager.ui.common.util.DialogUtil;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.misc.ErrorUtil;
import io.github.ap_manager.util.nativecore.RustFastCore;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Read-only SDK, Billing, DRM, Integrity & Security Control-Point Mapper.
 *
 * <p>Traces exact {@code Class -> Method} call-sites inside DEX bytecode so app developers
 * can verify where billing/subscription SDKs, MediaDrm, Play Integrity, SSL pinning,
 * KeyStore/Biometrics, and tamper checks live, and spot unsafe client-side trust stubs.</p>
 */
public final class ApkSdkControlMapper {

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_DEBUGGABLE = 0x0101000f;
    private static final int ATTR_ALLOW_BACKUP = 0x01010280;
    private static final int ATTR_CLEARTEXT = 0x010104ec;
    private static final int ATTR_NETSEC = 0x01010527;

    public static final class SdkReport {
        public String packageName = "";
        public int targetSdk = -1;
        public boolean hasBillingPermission;
        public boolean hasNetworkSecurityConfig;
        public int dexCount;
        public int totalDexClasses;
        public int totalDexMethods;
        public int totalDexStrings;
        public boolean usedRustPreScan;
        public int scannedClasses;
        public long elapsedMs;
        public final Set<String> billingSites = new LinkedHashSet<>();
        public final Set<String> drmIntegritySites = new LinkedHashSet<>();
        public final Set<String> sslKeystoreSites = new LinkedHashSet<>();
        public final Set<String> tamperCheckSites = new LinkedHashSet<>();
        public final Set<String> auditWarnings = new LinkedHashSet<>();
    }

    private ApkSdkControlMapper() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Mapping Billing, DRM & Protection call-sites...");
        AppExecutors.io().execute(() -> {
            try {
                SdkReport report = analyze(apk);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    showDialog(activity, dialogUtil, apk, report);
                });
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
            }
        });
    }

    public static SdkReport analyze(File apk) throws Exception {
        long t0 = System.currentTimeMillis();
        SdkReport report = new SdkReport();

        RustFastCore.ApkDexSummary nativeSummary = RustFastCore.scanApkDex(apk, 20);
        if (nativeSummary != null) {
            report.usedRustPreScan = true;
            report.dexCount = nativeSummary.dexCount;
            report.totalDexClasses = nativeSummary.totalClasses;
            report.totalDexMethods = nativeSummary.totalMethods;
            report.totalDexStrings = nativeSummary.totalStrings;
            for (String s : nativeSummary.billingHints) addBounded(report.billingSites, "[Rust DEX Str] " + s, 90);
            for (String s : nativeSummary.drmIntegrityHints) addBounded(report.drmIntegritySites, "[Rust DEX Str] " + s, 80);
            for (String s : nativeSummary.sslHints) addBounded(report.sslKeystoreSites, "[Rust DEX Str] " + s, 80);
            for (String s : nativeSummary.tamperHints) addBounded(report.tamperCheckSites, "[Rust DEX Str] " + s, 70);
        }

        try (ZipFile zip = new ZipFile(apk)) {
            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr != null) {
                try (InputStream is = zip.getInputStream(manHdr)) {
                    AndroidManifestBlock man = AndroidManifestBlock.load(new ByteArrayInputStream(readBounded(is)));
                    if (man.getPackageName() != null) report.packageName = man.getPackageName();
                    inspectManifest(man, report);
                }
            }
        }

        final int MAX_CLASSES = 5000;
        try {
            MultiDexContainer<? extends DexBackedDexFile> container = DexFileFactory.loadDexContainer(apk, null);
            for (String entryName : container.getDexEntryNames()) {
                MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
                if (entry == null) continue;
                DexBackedDexFile dex = entry.getDexFile();
                for (ClassDef cd : dex.getClasses()) {
                    if (report.scannedClasses >= MAX_CLASSES) break;
                    String type = cd.getType();
                    if (isAndroidBoilerplate(type)) continue;
                    report.scannedClasses++;
                    inspectClass(cd, report);
                }
                if (report.scannedClasses >= MAX_CLASSES) break;
            }
        } catch (Throwable t) {
            addBounded(report.auditWarnings, "DEX parse warning: " + t.getMessage(), 30);
        }

        report.elapsedMs = Math.max(1L, System.currentTimeMillis() - t0);
        return report;
    }

    private static void inspectManifest(AndroidManifestBlock man, SdkReport report) {
        try {
            Integer ts = man.getTargetSdkVersion();
            if (ts != null) report.targetSdk = ts;
        } catch (Exception ignored) {}

        ResXmlElement root = man.getManifestElement();
        if (root != null) {
            for (Iterator<ResXmlElement> it = root.getElements(); it.hasNext(); ) {
                ResXmlElement el = it.next();
                if ("uses-permission".equals(el.getName())) {
                    ResXmlAttribute na = el.searchAttributeByResourceId(ATTR_NAME);
                    String p = na != null ? na.getValueAsString() : null;
                    if ("com.android.vending.BILLING".equals(p)) {
                        report.hasBillingPermission = true;
                    }
                }
            }
        }

        ResXmlElement app = man.getApplicationElement();
        if (app != null) {
            if (getBool(app, ATTR_DEBUGGABLE, false)) {
                addBounded(report.auditWarnings, "Manifest: android:debuggable=\"true\" enabled (strip before release)", 30);
            }
            if (getBool(app, ATTR_ALLOW_BACKUP, false)) {
                addBounded(report.auditWarnings, "Manifest: android:allowBackup=\"true\" (app data/prefs can be backed up)", 30);
            }
            if (getBool(app, ATTR_CLEARTEXT, false)) {
                addBounded(report.auditWarnings, "Manifest: usesCleartextTraffic=\"true\" allows HTTP traffic", 30);
            }
            ResXmlAttribute nsAttr = app.searchAttributeByResourceId(ATTR_NETSEC);
            if (nsAttr != null && nsAttr.getValueAsString() != null && !nsAttr.getValueAsString().isEmpty()) {
                report.hasNetworkSecurityConfig = true;
            }
        }
    }

    private static void inspectClass(ClassDef cd, SdkReport report) {
        String clsJava = toJavaName(cd.getType());
        boolean isTrustManager = false;
        boolean isHostnameVerifier = false;
        for (String iface : cd.getInterfaces()) {
            if ("Ljavax/net/ssl/X509TrustManager;".equals(iface)) isTrustManager = true;
            if ("Ljavax/net/ssl/HostnameVerifier;".equals(iface)) isHostnameVerifier = true;
        }

        for (Method m : cd.getMethods()) {
            String mName = m.getName();
            String caller = clsJava + "." + mName + "()";
            MethodImplementation impl = m.getImplementation();
            if (impl == null) continue;

            int instCount = 0;
            for (Instruction inst : impl.getInstructions()) {
                instCount++;
                if (!(inst instanceof ReferenceInstruction ri)) continue;
                Object ref = ri.getReference();
                if (ref instanceof MethodReference mr) {
                    classifyMethodCall(caller, mr, report);
                } else if (ref instanceof StringReference sr) {
                    classifyStringSignal(caller, sr.getString(), report);
                }
            }

            if (isTrustManager && "checkServerTrusted".equals(mName) && instCount <= 3) {
                addBounded(report.auditWarnings,
                        "Weak TLS: Empty/trivial X509TrustManager.checkServerTrusted in " + clsJava, 30);
            }
            if (isHostnameVerifier && "verify".equals(mName) && instCount <= 3) {
                addBounded(report.auditWarnings,
                        "Weak TLS: Trivial HostnameVerifier.verify (likely returns true) in " + clsJava, 30);
            }
        }
    }

    private static void classifyMethodCall(String caller, MethodReference mr, SdkReport report) {
        String owner = mr.getDefiningClass();
        String mName = mr.getName();
        String target = shortOwner(owner) + "." + mName;

        // 1. Billing & Subscriptions
        if (owner.startsWith("Lcom/android/billingclient/")
                || owner.startsWith("Lcom/revenuecat/purchases/")
                || owner.startsWith("Lcom/adapty/")
                || owner.startsWith("Lcom/qonversion/")
                || owner.startsWith("Lcom/huawei/hms/iap/")
                || owner.contains("IInAppBillingService")) {
            addBounded(report.billingSites, caller + " -> " + target, 90);
            return;
        }

        // App-internal entitlement / paywall helper calls (read-only location aid)
        String lowerName = mName.toLowerCase(Locale.ROOT);
        if (lowerName.contains("entitlement") || lowerName.contains("subscribed")
                || lowerName.contains("subscription") || lowerName.contains("paywall")
                || lowerName.contains("purchaseverified") || lowerName.equals("ispremium")
                || lowerName.equals("ispro") || lowerName.equals("isvip")) {
            addBounded(report.billingSites, caller + " -> [Entitlement] " + target, 90);
            return;
        }

        // 2. DRM, Play Integrity, Biometrics & Licensing
        if (owner.equals("Landroid/media/MediaDrm;")
                || owner.startsWith("Lcom/google/android/play/core/integrity/")
                || owner.startsWith("Lcom/google/android/gms/safetynet/")
                || owner.startsWith("Lcom/google/android/vending/licensing/")
                || owner.equals("Landroid/hardware/biometrics/BiometricPrompt;")
                || owner.equals("Landroidx/biometric/BiometricPrompt;")) {
            addBounded(report.drmIntegritySites, caller + " -> " + target, 80);
            return;
        }
        if (owner.equals("Landroid/content/pm/PackageManager;")
                && ("getPackageInfo".equals(mName) || "hasSigningCertificate".equals(mName))) {
            addBounded(report.drmIntegritySites, caller + " -> [Pkg/Sig] " + target, 80);
            return;
        }

        // 3. SSL Pinning, KeyStore & Crypto
        if (owner.contains("CertificatePinner")
                || owner.equals("Ljavax/net/ssl/TrustManagerFactory;")
                || owner.equals("Ljavax/net/ssl/X509TrustManager;")
                || owner.equals("Ljavax/net/ssl/HostnameVerifier;")
                || owner.equals("Ljavax/net/ssl/SSLContext;")
                || owner.startsWith("Ljava/security/KeyStore")
                || owner.startsWith("Landroid/security/keystore/")) {
            addBounded(report.sslKeystoreSites, caller + " -> " + target, 80);
            return;
        }

        // 4. Tamper / Debugger APIs
        if (owner.equals("Landroid/os/Debug;") && "isDebuggerConnected".equals(mName)) {
            addBounded(report.tamperCheckSites, caller + " -> Debug.isDebuggerConnected", 70);
        }
    }

    private static void classifyStringSignal(String caller, String s, SdkReport report) {
        if (s == null || s.length() < 4 || s.length() > 160) return;
        String l = s.toLowerCase(Locale.ROOT);
        if (l.equals("/system/bin/su") || l.equals("/system/xbin/su")
                || l.contains("frida-server") || l.equals("frida")
                || l.equals("xposed") || l.equals("magisk") || l.equals("ptrace")) {
            addBounded(report.tamperCheckSites, caller + " [str: \"" + s + "\"]", 70);
        } else if (l.equals("edef8ba9-79d6-4ace-a3c8-27dcd51d21ed") || l.contains("widevine")) {
            addBounded(report.drmIntegritySites, caller + " [Widevine DRM]", 80);
        } else if (l.startsWith("sha256/") && s.length() > 20) {
            addBounded(report.sslKeystoreSites, caller + " [Pin: " + s + "]", 80);
        }
    }

    private static void showDialog(MainActivity activity, DialogUtil dialogUtil, File apk, SdkReport report) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText filterEdit = new EditText(activity);
        filterEdit.setHint("Filter class, billing, DRM, SSL, keystore, warning...");
        filterEdit.setSingleLine(true);
        root.addView(filterEdit);

        HorizontalScrollView hsv = new HorizontalScrollView(activity);
        LinearLayout chipRow = new LinearLayout(activity);
        chipRow.setOrientation(LinearLayout.HORIZONTAL);
        chipRow.setPadding(0, Math.round(6 * d), 0, Math.round(6 * d));
        hsv.addView(chipRow);
        root.addView(hsv);

        TextView tv = new TextView(activity);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(11.5f);
        tv.setTextIsSelectable(true);
        tv.setPadding(0, Math.round(6 * d), 0, Math.round(6 * d));

        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(410 * d)));

        final int[] activeTab = {0};
        Runnable refresh = () -> {
            String full = formatReport(apk, report, activeTab[0]);
            String q = filterEdit.getText().toString().trim().toLowerCase(Locale.ROOT);
            if (q.isEmpty()) {
                tv.setText(full);
                return;
            }
            StringBuilder sb = new StringBuilder();
            for (String line : full.split("\n")) {
                if (line.startsWith("===") || line.toLowerCase(Locale.ROOT).contains(q)) {
                    sb.append(line).append('\n');
                }
            }
            tv.setText(sb.toString());
        };

        String[] tabLabels = {
                "All",
                "Billing (" + report.billingSites.size() + ")",
                "DRM/Int (" + report.drmIntegritySites.size() + ")",
                "SSL/Key (" + report.sslKeystoreSites.size() + ")",
                "Tamper (" + report.tamperCheckSites.size() + ")",
                "Warnings (" + report.auditWarnings.size() + ")"
        };
        for (int i = 0; i < tabLabels.length; i++) {
            final int idx = i;
            Button b = new Button(activity, null, android.R.attr.buttonStyleSmall);
            b.setText(tabLabels[i]);
            b.setAllCaps(false);
            b.setOnClickListener(v -> {
                activeTab[0] = idx;
                refresh.run();
            });
            chipRow.addView(b);
        }

        filterEdit.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { refresh.run(); }
        });

        refresh.run();

        String exportText = formatReport(apk, report, 0);
        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("SDK & Protection Call-Site Map")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(android.R.string.copy, (d1, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("SDK Control Map", exportText));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                })
                .setNegativeButton("Save .txt", (d1, w) -> saveReport(activity, apk, exportText))
                .create());
    }

    private static void saveReport(MainActivity activity, File apk, String text) {
        AppExecutors.io().execute(() -> {
            File out = new File(apk.getParentFile(), apk.getName() + "_sdk_audit.txt");
            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(text.getBytes(StandardCharsets.UTF_8));
                AppExecutors.runOnUiIfAlive(activity, () ->
                        Extensions.showMessage(activity, "Saved: " + out.getName()));
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () ->
                        Extensions.showMessage(activity, "Save failed: " + e.getMessage()));
            }
        });
    }

    private static String formatReport(File apk, SdkReport r, int sectionFilter) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== READ-ONLY SDK & PROTECTION CALL-SITE MAP ===\n");
        sb.append("Purpose: Developer QA & Security Audit (No auto-bypass/cracking)\n");
        sb.append("APK: ").append(apk.getName()).append('\n');
        sb.append("Package: ").append(r.packageName).append('\n');
        sb.append("Target SDK: ").append(r.targetSdk > 0 ? r.targetSdk : "Unknown")
                .append(" | BILLING perm: ").append(r.hasBillingPermission)
                .append(" | NetSecConfig: ").append(r.hasNetworkSecurityConfig).append('\n');
        sb.append("Scanned classes: ").append(r.scannedClasses)
                .append(r.usedRustPreScan
                        ? " (Rust mmap full APK: " + r.dexCount + " DEX, " + r.totalDexClasses + " classes, "
                        + r.totalDexMethods + " methods, " + r.totalDexStrings + " strings)"
                        : "")
                .append(" in ").append(r.elapsedMs).append(" ms\n\n");

        if (sectionFilter == 0 || sectionFilter == 1) {
            appendSection(sb, "1. Billing & Subscription Call-Sites", r.billingSites,
                    "Verify purchase tokens & subscription state on your backend server.");
        }
        if (sectionFilter == 0 || sectionFilter == 2) {
            appendSection(sb, "2. DRM, Play Integrity & Biometrics Call-Sites", r.drmIntegritySites,
                    "Check integrity verdict decoding & MediaDrm session lifecycle.");
        }
        if (sectionFilter == 0 || sectionFilter == 3) {
            appendSection(sb, "3. SSL Pinning, TrustManager & KeyStore Call-Sites", r.sslKeystoreSites,
                    "Ensure pin rotation backup keys exist and certificates validate strictly.");
        }
        if (sectionFilter == 0 || sectionFilter == 4) {
            appendSection(sb, "4. Tamper / Debugger / Hook Signal Call-Sites", r.tamperCheckSites,
                    "Located heuristic checks across app classes.");
        }
        if (sectionFilter == 0 || sectionFilter == 5) {
            appendSection(sb, "5. Security & Misconfiguration Audit Warnings", r.auditWarnings,
                    "Fix any flagged items before publishing.");
        }
        return sb.toString();
    }

    private static void appendSection(StringBuilder sb, String title, Set<String> items, String hint) {
        sb.append("=== ").append(title).append(" (").append(items.size()).append(") ===\n");
        sb.append("Tip: ").append(hint).append('\n');
        if (items.isEmpty()) {
            sb.append("  (none detected)\n\n");
            return;
        }
        for (String item : items) {
            sb.append("  • ").append(item).append('\n');
        }
        sb.append('\n');
    }

    private static boolean isAndroidBoilerplate(String desc) {
        return desc.startsWith("Landroid/") || desc.startsWith("Landroidx/")
                || desc.startsWith("Ljava/") || desc.startsWith("Ljavax/")
                || desc.startsWith("Lkotlin/") || desc.startsWith("Lkotlinx/")
                || desc.startsWith("Lcom/google/android/material/");
    }

    private static String toJavaName(String dexDesc) {
        if (dexDesc == null) return "";
        String s = dexDesc;
        if (s.startsWith("L") && s.endsWith(";")) s = s.substring(1, s.length() - 1);
        return s.replace('/', '.');
    }

    private static String shortOwner(String owner) {
        String j = toJavaName(owner);
        int last = j.lastIndexOf('.');
        return last >= 0 ? j.substring(last + 1) : j;
    }

    private static void addBounded(Set<String> set, String item, int max) {
        if (set.size() < max) set.add(item);
    }

    private static boolean getBool(ResXmlElement el, int attrId, boolean fallback) {
        ResXmlAttribute attr = el.searchAttributeByResourceId(attrId);
        if (attr == null) return fallback;
        try {
            return attr.getValueAsBoolean();
        } catch (Exception ignored) {
            String v = attr.getValueAsString();
            if ("true".equalsIgnoreCase(v)) return true;
            if ("false".equalsIgnoreCase(v)) return false;
            return fallback;
        }
    }

    private static byte[] readBounded(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        int total = 0;
        while ((n = is.read(buf)) != -1) {
            total += n;
            if (total > 8 * 1024 * 1024) throw new IOException("Manifest exceeds 8 MB limit");
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }
}
