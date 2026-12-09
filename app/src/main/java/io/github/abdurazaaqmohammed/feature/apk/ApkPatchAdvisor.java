package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;
import android.graphics.Typeface;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.DexFile;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.feature.apk.flutter.FlutterToolsDialog;
import io.github.abdurazaaqmohammed.feature.apk.frida.FridaGadgetDialog;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;

/**
 * APK-level Smart Patch Advisor: inspects an APK's stack, protections, DEX symbols,
 * and native libraries to present concrete, transparent patch suggestions with exact
 * details on what each patch modifies.
 */
public final class ApkPatchAdvisor {

    public static final class AdviceReport {
        public final List<String> findings = new ArrayList<>();
        public final List<String> patchCandidates = new ArrayList<>();
        public boolean hasFlutter;
        public boolean hasPairip;
        public boolean hasIl2Cpp;
        public boolean hasGmsSignIn;
        public boolean hasAds;
        public boolean hasSslPinning;
        public int dexCount;
        public int soCount;
    }

    private ApkPatchAdvisor() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, ApkInfoDialogs hostDialogs, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Analyzing APK for smart patch suggestions...");

        AppExecutors.io().execute(() -> {
            try {
                AdviceReport report = analyzeApk(apk);
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> showReportDialog(activity, dialogUtil, hostDialogs, apk, report));
            } catch (Exception e) {
                pm.dismiss();
                new ErrorUtil(activity).showError(e);
            }
        });
    }

    public static AdviceReport analyzeApk(File apk) throws Exception {
        AdviceReport report = new AdviceReport();
        ApkProtectionDetector.Result prot = ApkProtectionDetector.detect(apk);
        if (prot.isProtected) {
            report.findings.add("Protections detected: " + prot.getSummary());
        } else {
            report.findings.add("No known packer shell detected (standard DEX/Native APK).");
        }

        try (ZipFile zip = new ZipFile(apk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory()) continue;
                String name = fh.getFileName();
                if (name == null) continue;
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.startsWith("classes") && lower.endsWith(".dex")) report.dexCount++;
                if (lower.endsWith(".so")) {
                    report.soCount++;
                    if (lower.endsWith("/libflutter.so")) report.hasFlutter = true;
                    if (lower.endsWith("/libil2cpp.so")) report.hasIl2Cpp = true;
                    if (lower.endsWith("/libpairipcore.so")) report.hasPairip = true;
                }
            }
        }

        try {
            MultiDexContainer<? extends com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile> container =
                    DexFileFactory.loadDexContainer(apk, null);
            int scannedClasses = 0;
            for (String entryName : container.getDexEntryNames()) {
                MultiDexContainer.DexEntry<? extends com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile> entry =
                        container.getEntry(entryName);
                if (entry == null) continue;
                DexFile df = entry.getDexFile();
                for (ClassDef cd : df.getClasses()) {
                    scannedClasses++;
                    String t = cd.getType();
                    if (t.startsWith("Landroid/") || t.startsWith("Landroidx/") || t.startsWith("Lkotlin/")) {
                        continue;
                    }
                    if (t.contains("com/pairip/")) report.hasPairip = true;
                    if (t.contains("google/android/gms/auth") || t.contains("play/core/integrity")) {
                        report.hasGmsSignIn = true;
                    }
                    if (t.contains("google/android/gms/ads") || t.contains("applovin") || t.contains("unity3d/ads")) {
                        report.hasAds = true;
                    }
                    if (t.contains("CertificatePinner") || t.contains("TrustKit")) {
                        report.hasSslPinning = true;
                    }
                    if (report.patchCandidates.size() < 40) {
                        for (Method m : cd.getMethods()) {
                            String mn = m.getName().toLowerCase(Locale.ROOT);
                            String rt = m.getReturnType();
                            if (("Z".equals(rt) || "I".equals(rt))
                                    && (mn.contains("ispro") || mn.contains("ispremium")
                                    || mn.contains("isvip") || mn.contains("issubscribed")
                                    || mn.contains("isrooted") || mn.contains("detectfrida")
                                    || mn.contains("checklicense") || mn.contains("verifysig"))) {
                                report.patchCandidates.add(t + "->" + m.getName() + "(...)" + rt);
                            }
                        }
                    }
                }
            }
            report.findings.add("DEX files: " + report.dexCount + " | Classes scanned: " + scannedClasses + " | Native libs (.so): " + report.soCount);
        } catch (Throwable ignored) {
            report.findings.add("DEX files: " + report.dexCount + " | Native libs (.so): " + report.soCount);
        }

        if (report.hasFlutter) report.findings.add("Flutter engine detected (libflutter.so) -> Flutter SSL Patcher recommended.");
        if (report.hasIl2Cpp) report.findings.add("Unity IL2CPP detected (libil2cpp.so) -> IL2CPP Dumper available.");
        if (report.hasPairip) report.findings.add("Google Play PairIP detected -> PairIP Split Cleaner recommended.");
        if (report.hasGmsSignIn) {
            report.findings.add("Google Sign-In / Play Integrity references found -> Note: GMS checks run in Google Play Services (requires Root/LSPosed or original signing key).");
        }
        return report;
    }

    private static void showReportDialog(MainActivity activity, DialogUtil dialogUtil, ApkInfoDialogs hostDialogs, File apk, AdviceReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== APK Analysis ===\n");
        for (String f : report.findings) {
            sb.append("â€¢ ").append(f).append('\n');
        }
        sb.append("\n=== Recommended Smart Patches ===\n");
        sb.append("1. Signature Verification Kill (PMS Hook + Multi-process + HiddenApiBypass)\n");
        if (report.hasPairip) sb.append("2. PairIP & Split Integrity Cleaner (preserves VM runtime if used)\n");
        if (report.hasFlutter) sb.append("3. Flutter libflutter.so SSL Pinning Bypass\n");
        sb.append("4. Debuggable + MITM Network Security Config Patcher\n");
        if (report.hasAds) sb.append("5. Kill Ad Dialogs / Ad SDKs\n");
        sb.append("6. Inject Frida Gadget (for Live Runtime Hooks)\n");

        if (!report.patchCandidates.isEmpty()) {
            sb.append("\n=== High-Value DEX Method Candidates ===\n");
            for (String c : report.patchCandidates) {
                sb.append("â€¢ ").append(c).append('\n');
            }
        }

        TextView tv = new TextView(activity);
        tv.setText(sb.toString());
        tv.setTextIsSelectable(true);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(12);
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad, pad, pad);
        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("Smart Patch Advisor")
                .setView(sv)
                .setPositiveButton("Apply Suggested...", (d, w) -> showQuickActionPicker(activity, dialogUtil, hostDialogs, apk, report))
                .setNeutralButton("Patch Audit Log", (d, w) -> PatchAuditLog.showDialog(activity, apk.getName()))
                .setNegativeButton(android.R.string.cancel, null)
                .create());
    }

    private static void showQuickActionPicker(MainActivity activity, DialogUtil dialogUtil, ApkInfoDialogs hostDialogs, File apk, AdviceReport report) {
        List<String> labels = new ArrayList<>();
        List<Runnable> actions = new ArrayList<>();

        labels.add("All-in-One Protection Remover (PairIP / Anti-Tamper / SigKill / Privacy / Ads)");
        actions.add(() -> ApkProtectionRemover.show(activity, dialogUtil, apk));

        labels.add("APK Flow & Controller Map (Classes / JNI .so / .io / Network)");
        actions.add(() -> ApkArchitectureFlowAnalyzer.show(activity, dialogUtil, apk));

        labels.add("SDK & Protection Call-Site Map (Billing / DRM / Integrity / SSL)");
        actions.add(() -> ApkSdkControlMapper.show(activity, dialogUtil, apk));

        labels.add("APK Bloat & 16KB ELF Alignment Audit (Android 15/16 Ready)");
        actions.add(() -> ApkBloatAndCompatAnalyzer.show(activity, dialogUtil, apk));

        labels.add("APK v1 vs v2 Diff Compare");
        actions.add(() -> ApkDiffComparator.pickAndCompare(activity, dialogUtil, apk));

        labels.add("APK Performance & Stability Fixer (Alignment / Exported / ABI Slim)");
        actions.add(() -> ApkPerformanceFixer.show(activity, dialogUtil, apk));

        labels.add("Kill Signature Verification (Patches Manifest + SigKill DEX + Re-signs)");
        actions.add(() -> new ApkSignatureTools(activity, dialogUtil, activity.uiHelper, true).killSignatureVerification(apk));

        labels.add("Debug + MITM Patch (Enables debuggable + user CA trust in XML)");
        actions.add(() -> ApkDebugMitmPatcher.show(activity, dialogUtil, apk));

        if (report.hasPairip) {
            labels.add("PairIP / Split Cleaner (Strips split meta + license checks)");
            actions.add(() -> ApkPairipSplitCleaner.show(activity, dialogUtil, apk));
        }
        if (report.hasFlutter) {
            labels.add("Flutter SSL Patcher (Patches session_verify_cert_chain in libflutter.so)");
            actions.add(() -> FlutterToolsDialog.showForApk(activity, apk, apk.getName()));
        }
        if (report.hasAds && hostDialogs != null) {
            labels.add("Kill Ads & Dialogs");
            actions.add(() -> hostDialogs.showKillAdsDialog(apk));
        }
        labels.add("Cross-Version Compatibility Patch (Old <-> New Android SDK/Exported/Splits)");
        actions.add(() -> ApkCompatPatcher.show(activity, dialogUtil, apk));

        labels.add("Inject Frida Gadget (Enables Live Patching inside running APK)");
        actions.add(() -> FridaGadgetDialog.showForApk(activity, apk, apk.getName()));

        new MaterialAlertDialogBuilder(activity)
                .setTitle("Choose Exact Patch Recipe")
                .setItems(labels.toArray(new String[0]), (d, which) -> actions.get(which).run())
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }
}
