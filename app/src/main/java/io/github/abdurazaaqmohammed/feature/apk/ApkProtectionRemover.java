package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;
import android.graphics.Typeface;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Unified Protection Analyzer & Remover.
 *
 * <p>Inspects an APK for PairIP / Play Split metadata, anti-tamper / root / Frida /
 * debugger checks, signature verification, tracking SDKs, and Ad SDKs, then runs
 * selected clean passes in sequence and re-signs cleanly with {@link SignWrapper}.
 */
public final class ApkProtectionRemover {

    public static final class ScanReport {
        public final List<String> protections = new ArrayList<>();
        public boolean hasPairipOrSplit;
        public boolean hasAntiTamperChecks;
        public boolean hasAds;
        public boolean hasTelemetry;
        public int antiTamperMethodCount;
        public int dexCount;
        public int soCount;
    }

    public static final class CleanOptions {
        public boolean removePairipAndSplits;
        public boolean bypassAntiTamperChecks;
        public boolean injectSigKill = true;
        public boolean enableDebugAndMitm;
        public boolean sanitizeTelemetry;
        public boolean cleanAdsSafe;
    }

    private ApkProtectionRemover() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Scanning APK protections...");

        AppExecutors.io().execute(() -> {
            try {
                ScanReport report = scan(apk);
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> showDialog(activity, dialogUtil, apk, report));
            } catch (Exception e) {
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> new ErrorUtil(activity).showError(e));
            }
        });
    }

    public static ScanReport scan(File apk) throws Exception {
        ScanReport report = new ScanReport();
        ApkProtectionDetector.Result det = ApkProtectionDetector.detect(apk);
        report.protections.addAll(det.protections);

        try (ZipFile zip = new ZipFile(apk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory()) continue;
                String name = fh.getFileName();
                if (name == null) continue;
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.startsWith("classes") && lower.endsWith(".dex") && !lower.contains("/")) {
                    report.dexCount++;
                }
                if (lower.endsWith(".so")) {
                    report.soCount++;
                    if (lower.endsWith("/libpairipcore.so")) report.hasPairipOrSplit = true;
                }
                if (lower.contains("pairip") || lower.contains("splitcompat")) {
                    report.hasPairipOrSplit = true;
                }
            }
        }

        for (String p : report.protections) {
            String lp = p.toLowerCase(Locale.ROOT);
            if (lp.contains("pairip") || lp.contains("split")) report.hasPairipOrSplit = true;
        }

        File workDir = new File(apk.getParentFile() != null ? apk.getParentFile() : new File("/data/local/tmp"),
                ".ap_protscan_" + System.nanoTime());
        if (!workDir.mkdirs()) {
            File sysTmp = new File(System.getProperty("java.io.tmpdir", "/tmp"), "ap_protscan_" + System.nanoTime());
            sysTmp.mkdirs();
            workDir = sysTmp;
        }

        try (ZipFile zip = new ZipFile(apk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory()) continue;
                String name = fh.getFileName();
                if (name == null || !name.startsWith("classes") || !name.endsWith(".dex") || name.contains("/")) {
                    continue;
                }
                File dexFile = new File(workDir, name);
                try (InputStream is = zip.getInputStream(fh);
                     FileOutputStream fos = new FileOutputStream(dexFile)) {
                    byte[] buf = new byte[32768];
                    int n;
                    while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                }
                DexBackedDexFile dex = DexFileFactory.loadDexFile(dexFile, null);
                for (ClassDef cd : dex.getClasses()) {
                    String type = cd.getType();
                    String lt = type.toLowerCase(Locale.ROOT);
                    if (lt.contains("pairip")) report.hasPairipOrSplit = true;
                    if (lt.contains("/google/android/gms/ads") || lt.contains("applovin")
                            || lt.contains("unity3d/ads") || lt.contains("ironsource")) {
                        report.hasAds = true;
                    }
                    if (lt.contains("firebase/analytics") || lt.contains("crashlytics")
                            || lt.contains("appsflyer") || lt.contains("facebook/appevents")) {
                        report.hasTelemetry = true;
                    }
                    if (!shouldSkipClass(type)) {
                        for (Method m : cd.getDirectMethods()) {
                            if (isAntiTamperCheckMethod(type, m)) {
                                report.hasAntiTamperChecks = true;
                                report.antiTamperMethodCount++;
                            }
                        }
                        for (Method m : cd.getVirtualMethods()) {
                            if (isAntiTamperCheckMethod(type, m)) {
                                report.hasAntiTamperChecks = true;
                                report.antiTamperMethodCount++;
                            }
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        } finally {
            deleteDir(workDir);
        }

        return report;
    }

    private static void showDialog(MainActivity activity, DialogUtil dialogUtil, File apk, ScanReport report) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(16 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad / 2, pad, pad / 2);

        TextView summaryTv = new TextView(activity);
        StringBuilder sb = new StringBuilder();
        sb.append("Detected Layers:\n");
        if (report.protections.isEmpty()) {
            sb.append("- Standard DEX / Native APK (").append(report.dexCount).append(" dex, ")
                    .append(report.soCount).append(" .so)\n");
        } else {
            for (String p : report.protections) {
                sb.append("- ").append(p).append('\n');
            }
        }
        sb.append("- Anti-Tamper / Root / Frida / Debug boolean checks: ")
                .append(report.antiTamperMethodCount).append('\n');
        sb.append("- Ad SDKs: ").append(report.hasAds ? "Detected" : "Not detected")
                .append(" | Telemetry SDKs: ").append(report.hasTelemetry ? "Detected" : "Not detected")
                .append("\n\nNote: Server-side API auth, hardware Play Integrity, and store billing stay untouched.");

        summaryTv.setText(sb.toString());
        summaryTv.setTypeface(Typeface.MONOSPACE);
        summaryTv.setTextSize(12);
        summaryTv.setPadding(0, 0, 0, Math.round(10 * d));
        root.addView(summaryTv);

        CheckBox cbPairip = new CheckBox(activity);
        cbPairip.setText("Strip PairIP & Split Metadata");
        cbPairip.setChecked(report.hasPairipOrSplit);
        root.addView(cbPairip);

        CheckBox cbSigKill = new CheckBox(activity);
        cbSigKill.setText("Inject Signature Kill + Original APK Hook (Recommended)");
        cbSigKill.setChecked(true);
        root.addView(cbSigKill);

        CheckBox cbTamper = new CheckBox(activity);
        cbTamper.setText("Neutralize Root / Frida / Xposed / Debugger Checks (" + report.antiTamperMethodCount + " found)");
        cbTamper.setChecked(report.hasAntiTamperChecks);
        root.addView(cbTamper);

        CheckBox cbMitm = new CheckBox(activity);
        cbMitm.setText("Enable Debuggable + User CA MITM Trust (For Traffic Analysis)");
        cbMitm.setChecked(false);
        root.addView(cbMitm);

        CheckBox cbTelemetry = new CheckBox(activity);
        cbTelemetry.setText("Safe Telemetry & Tracker Clean (Preserves UI Callbacks)");
        cbTelemetry.setChecked(false);
        root.addView(cbTelemetry);

        CheckBox cbAds = new CheckBox(activity);
        cbAds.setText("Safe Banner / Init Ad Clean (Preserves Button Listeners)");
        cbAds.setChecked(false);
        root.addView(cbAds);

        ScrollView sv = new ScrollView(activity);
        sv.addView(root);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("Protection Remover (All-in-One)")
                .setView(sv)
                .setNeutralButton("Compat & Permissions", (dlg, which) ->
                        ApkCompatPatcher.show(activity, dialogUtil, apk))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton("Clean & Sign APK", (dlg, which) -> {
                    CleanOptions opts = new CleanOptions();
                    opts.removePairipAndSplits = cbPairip.isChecked();
                    opts.injectSigKill = cbSigKill.isChecked();
                    opts.bypassAntiTamperChecks = cbTamper.isChecked();
                    opts.enableDebugAndMitm = cbMitm.isChecked();
                    opts.sanitizeTelemetry = cbTelemetry.isChecked();
                    opts.cleanAdsSafe = cbAds.isChecked();
                    executePipeline(activity, apk, opts);
                })
                .show());
    }

    private static void executePipeline(MainActivity activity, File inputApk, CleanOptions opts) {
        if (!opts.removePairipAndSplits && !opts.injectSigKill && !opts.bypassAntiTamperChecks
                && !opts.enableDebugAndMitm && !opts.sanitizeTelemetry && !opts.cleanAdsSafe) {
            Extensions.showMessage(activity, "Select at least one protection layer to clean.");
            return;
        }
        SignWrapper.requireAuth(activity, sw -> {
            ProgressManager pm = new ProgressManager(activity, true).show();
            pm.setText("Cleaning selected protections...");
            AppExecutors.io().execute(() -> {
                List<File> tempFiles = new ArrayList<>();
                File current = inputApk;
                StringBuilder summary = new StringBuilder();
                try {
                    if (opts.removePairipAndSplits) {
                        AppExecutors.runOnUiIfAlive(activity, () -> pm.setText("Stripping PairIP & Split metadata..."));
                        ApkPairipSplitCleaner.Options pOpts = new ApkPairipSplitCleaner.Options();
                        pOpts.preserveVmRuntimeIfUsed = false;
                        ApkPairipSplitCleaner.Result pRes = ApkPairipSplitCleaner.cleanApk(activity, current, pOpts);
                        if (pRes.outputApk != null && pRes.outputApk.isFile()) {
                            tempFiles.add(pRes.outputApk);
                            current = pRes.outputApk;
                            summary.append("PairIP/Split(").append(pRes.filesRemoved).append("f,")
                                    .append(pRes.dexMethodsPatched).append("m) ");
                        }
                    }

                    if (opts.bypassAntiTamperChecks) {
                        AppExecutors.runOnUiIfAlive(activity, () -> pm.setText("Neutralizing root/Frida/debug checks..."));
                        int[] count = {0};
                        File antiTamperOut = stripAntiTamperChecks(activity, current, count);
                        if (antiTamperOut != null && antiTamperOut.isFile()) {
                            tempFiles.add(antiTamperOut);
                            current = antiTamperOut;
                            summary.append("AntiTamper(").append(count[0]).append("m) ");
                        }
                    }

                    if (opts.enableDebugAndMitm) {
                        AppExecutors.runOnUiIfAlive(activity, () -> pm.setText("Patching debuggable & MITM CA..."));
                        File mitmOut = ApkDebugMitmPatcher.patch(activity, current, true, true, true);
                        if (mitmOut != null && mitmOut.isFile()) {
                            tempFiles.add(mitmOut);
                            current = mitmOut;
                            summary.append("Debug+MITM ");
                        }
                    }

                    if (opts.sanitizeTelemetry) {
                        AppExecutors.runOnUiIfAlive(activity, () -> pm.setText("Sanitizing telemetry (button-safe)..."));
                        ApkTelemetrySanitizer.Options tOpts = new ApkTelemetrySanitizer.Options();
                        ApkTelemetrySanitizer.Result tRes = ApkTelemetrySanitizer.sanitizeApk(activity, current, tOpts);
                        if (tRes.outputApk != null && tRes.outputApk.isFile()) {
                            tempFiles.add(tRes.outputApk);
                            current = tRes.outputApk;
                            summary.append("Telemetry(").append(tRes.dexMutations).append("m) ");
                        }
                    }

                    if (opts.cleanAdsSafe) {
                        AppExecutors.runOnUiIfAlive(activity, () -> pm.setText("Cleaning Ad SDK init/load (button-safe)..."));
                        ApkAdDialogKiller.Options aOpts = new ApkAdDialogKiller.Options();
                        ApkAdDialogKiller.Result aRes = ApkAdDialogKiller.processApk(activity, current, aOpts);
                        if (aRes.outputApk != null && aRes.outputApk.isFile()) {
                            tempFiles.add(aRes.outputApk);
                            current = aRes.outputApk;
                            summary.append("Ads(").append(aRes.callsNeutralized).append("calls) ");
                        }
                    }

                    if (opts.injectSigKill) {
                        AppExecutors.runOnUiIfAlive(activity, () -> pm.setText("Injecting PMS Signature Kill hook..."));
                        File sigOut = ApkSignatureKillEngine.killSignatureVerificationFromOriginal(
                                activity, inputApk, current, true);
                        if (sigOut != null && sigOut.isFile()) {
                            tempFiles.add(sigOut);
                            current = sigOut;
                            summary.append("SigKill ");
                        }
                    }

                    if (current.equals(inputApk)) {
                        pm.dismiss();
                        AppExecutors.runOnUiIfAlive(activity, () ->
                                Extensions.showMessage(activity, "No matching protection layers needed patching."));
                        return;
                    }

                    AppExecutors.runOnUiIfAlive(activity, () -> pm.setText("Signing clean APK..."));
                    String base = inputApk.getName().replaceFirst("(?i)\\.apk$", "");
                    File signed = FileUtils.getUnusedFile(new File(inputApk.getParentFile(), base + "_cleaned_signed.apk"));
                    sw.signApk(current, signed);

                    String sumStr = summary.toString().trim();
                    PatchAuditLog.record(
                            activity,
                            signed.getName(),
                            "PROTECTION_REMOVER",
                            sumStr.isEmpty() ? "Clean pipeline finished" : sumStr,
                            "Source APK: " + inputApk.getName() + "\nApplied: " + sumStr
                    );

                    pm.dismiss();
                    AppExecutors.runOnUiIfAlive(activity, () -> {
                        Extensions.showMessage(activity, "Saved " + signed.getName() + " (" + sumStr + ")");
                        activity.refreshAllPanes();
                    });
                } catch (Exception e) {
                    pm.dismiss();
                    AppExecutors.runOnUiIfAlive(activity, () -> new ErrorUtil(activity).showError(e));
                } finally {
                    for (File tf : tempFiles) {
                        try {
                            if (tf != null && tf.exists() && !tf.equals(inputApk)) {
                                tf.delete();
                            }
                        } catch (Throwable ignored) {}
                    }
                }
            });
        });
    }

    private static File stripAntiTamperChecks(Context context, File inputApk, int[] patchedCountOut) throws Exception {
        File workDir = new File(context.getCacheDir(), "antitamper_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }
        Map<String, File> replacements = new HashMap<>();
        int totalPatched = 0;

        try (ZipFile zip = new ZipFile(inputApk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory()) continue;
                String name = fh.getFileName();
                if (name == null || !name.startsWith("classes") || !name.endsWith(".dex") || name.contains("/")) {
                    continue;
                }
                File dexIn = new File(workDir, name);
                try (InputStream is = zip.getInputStream(fh);
                     FileOutputStream fos = new FileOutputStream(dexIn)) {
                    byte[] buf = new byte[32768];
                    int n;
                    while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                }
                File dexOut = new File(workDir, "patched_" + name);
                int count = patchAntiTamperDex(dexIn, dexOut);
                if (count > 0) {
                    totalPatched += count;
                    replacements.put(name, dexOut);
                }
            }
            if (patchedCountOut != null && patchedCountOut.length > 0) {
                patchedCountOut[0] = totalPatched;
            }
            if (totalPatched == 0) {
                return null;
            }
            File outApk = new File(workDir, "antitamper_stage.apk");
            File finalTmp = File.createTempFile("ap_antitamper_", ".apk", context.getCacheDir());
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, null, null);
            try (InputStream is = new java.io.FileInputStream(outApk);
                 FileOutputStream fos = new FileOutputStream(finalTmp)) {
                byte[] buf = new byte[32768];
                int n;
                while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
            }
            return finalTmp;
        } finally {
            deleteDir(workDir);
        }
    }

    private static int patchAntiTamperDex(File dexIn, File dexOut) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        int patched = 0;

        for (ClassDef cd : dex.getClasses()) {
            String type = cd.getType();
            boolean skip = shouldSkipClass(type);
            boolean modified = false;
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();

            for (Method m : cd.getDirectMethods()) {
                if (!skip && isAntiTamperCheckMethod(type, m)) {
                    direct.add(makeReturnFalseBooleanMethod(m));
                    modified = true;
                    patched++;
                } else {
                    direct.add(m);
                }
            }
            for (Method m : cd.getVirtualMethods()) {
                if (!skip && isAntiTamperCheckMethod(type, m)) {
                    virtual.add(makeReturnFalseBooleanMethod(m));
                    modified = true;
                    patched++;
                } else {
                    virtual.add(m);
                }
            }

            if (modified) {
                pool.internClass(new ImmutableClassDef(
                        cd.getType(), cd.getAccessFlags(), cd.getSuperclass(),
                        cd.getInterfaces(), cd.getSourceFile(), cd.getAnnotations(),
                        cd.getStaticFields(), cd.getInstanceFields(), direct, virtual));
            } else {
                pool.internClass(cd);
            }
        }

        if (patched == 0) return 0;
        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        try (FileOutputStream fos = new FileOutputStream(dexOut)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return patched;
    }

    private static Method makeReturnFalseBooleanMethod(Method m) {
        MethodImplementation orig = m.getImplementation();
        int regCount = Math.max(1, orig != null ? orig.getRegisterCount() : 1);
        ImmutableMethodImplementation newImpl = new ImmutableMethodImplementation(
                regCount,
                Arrays.asList(
                        new ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                        new ImmutableInstruction11x(Opcode.RETURN, 0)
                ),
                null,
                null
        );
        return new ImmutableMethod(
                m.getDefiningClass(),
                m.getName(),
                m.getParameters(),
                m.getReturnType(),
                m.getAccessFlags(),
                m.getAnnotations(),
                m.getHiddenApiRestrictions(),
                newImpl
        );
    }

    private static boolean shouldSkipClass(String type) {
        if (type == null) return true;
        String lt = type.toLowerCase(Locale.ROOT);
        if (lt.startsWith("landroid/") || lt.startsWith("landroidx/")
                || lt.startsWith("ljava/") || lt.startsWith("ljavax/")
                || lt.startsWith("lkotlin/") || lt.startsWith("lkotlinx/")
                || lt.startsWith("lmpmanager/")) {
            return true;
        }
        // Strictly never alter billing, purchase, entitlement, or store licensing classes.
        return lt.contains("billing") || lt.contains("purchase") || lt.contains("inapp")
                || lt.contains("iap") || lt.contains("subscription") || lt.contains("paywall")
                || lt.contains("entitlement") || lt.contains("play/core");
    }

    private static boolean isAntiTamperCheckMethod(String classType, Method m) {
        if (m == null || m.getImplementation() == null) return false;
        if (!"Z".equals(m.getReturnType())) return false;
        String name = m.getName();
        if (name == null || "<init>".equals(name) || "<clinit>".equals(name)) return false;
        String ln = name.toLowerCase(Locale.ROOT);
        String lc = classType != null ? classType.toLowerCase(Locale.ROOT) : "";

        // Never match billing/licensing methods even in app helper classes.
        if (ln.contains("license") || ln.contains("billing") || ln.contains("purchase")
                || ln.contains("premium") || ln.contains("subscribed") || ln.contains("pro")) {
            return false;
        }

        boolean rootCheck = ln.equals("isrooted") || ln.equals("isdevicerooted")
                || ln.equals("checkroot") || ln.equals("detectroot")
                || ln.equals("hasmagisk") || ln.equals("hassu") || ln.equals("checksu");
        boolean fridaOrXposedCheck = ln.contains("frida") || ln.contains("xposed")
                || ln.contains("lsposed") || ln.equals("ishooked") || ln.equals("detecthook");
        boolean debugOrEmuCheck = ln.equals("isdebuggerconnected") || ln.equals("isdebugging")
                || ln.equals("detectdebugger") || ln.equals("isemulator")
                || ln.equals("isrunningonemulator") || ln.equals("checkemulator");
        boolean tamperCheck = (ln.equals("istampered") || ln.equals("checktamper")
                || ln.equals("verifyapk")) && !lc.contains("billing");

        return rootCheck || fridaOrXposedCheck || debugOrEmuCheck || tamperCheck;
    }

    private static void deleteDir(File f) {
        if (f == null || !f.exists()) return;
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) deleteDir(c);
        }
        f.delete();
    }
}
