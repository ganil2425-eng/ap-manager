package io.github.ap_manager.feature.apk;

import android.graphics.Typeface;
import android.os.Environment;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.apksig.ApkVerifier;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.dexbacked.reference.DexBackedStringReference;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.DexFile;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import io.github.ap_manager.ui.common.util.DialogUtil;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.io.FileUtils;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.misc.ErrorUtil;
import io.github.ap_manager.utils.ApkZipAlignUtil;
import io.github.ap_manager.utils.CertUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Unified APK / DEX / Native / Memory Dump Hub.
 */
public final class ApkDumpHelper {

    private ApkDumpHelper() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, ApkInfoDialogs hostDialogs, File apk, String fileName) {
        if (activity == null || apk == null || !apk.isFile()) return;
        String[] options = new String[]{
                "1-Click Multi-Engine Dumper (Unity / Godot / Unreal / Flutter / Hermes)",
                "Full APK Analysis & Structure Dump (.txt)",
                "DEX Classes, Methods & Strings Dump (.txt)",
                "Root Memory DEX Dump (Jiagu / Packed Apps)",
                "Unity IL2CPP Self-Dumper (dump.cs + script.json)",
                "View / Export Patch Audit Log (.txt)"
        };
        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("Dump Hub — " + (fileName != null ? fileName : apk.getName()))
                .setItems(options, (d, which) -> {
                    switch (which) {
                        case 0 -> MultiEngineDumperDialog.show(activity, dialogUtil, hostDialogs, apk);
                        case 1 -> dumpFullApkReport(activity, dialogUtil, apk);
                        case 2 -> dumpDexCatalog(activity, apk);
                        case 3 -> JiaguUnpackDialog.show(activity, apk);
                        case 4 -> {
                            if (hostDialogs != null) hostDialogs.showIl2CppDumpDialog(apk, apk.getName());
                        }
                        case 5 -> PatchAuditLog.showDialog(activity, apk.getName());
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .create());
    }

    private static void dumpFullApkReport(MainActivity activity, DialogUtil dialogUtil, File apk) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Generating full APK dump...");
        AppExecutors.io().execute(() -> {
            try {
                StringBuilder sb = new StringBuilder(8192);
                sb.append("=== AP Manager Full APK Dump ===\n");
                sb.append("File: ").append(apk.getAbsolutePath()).append(" (").append(apk.length()).append(" bytes)\n");
                ApkProtectionDetector.Result prot = ApkProtectionDetector.detect(apk);
                sb.append("Protections: ").append(prot.isProtected ? prot.getSummary() : "None detected").append('\n');
                String alignIssue = ApkZipAlignUtil.installIssue(apk);
                sb.append("Zipalign / Installability: ").append(alignIssue == null ? "OK" : alignIssue).append('\n');

                try {
                    ApkVerifier.Result vr = new ApkVerifier.Builder(apk).build().verify();
                    sb.append("Signatures: V1=").append(vr.isVerifiedUsingV1Scheme())
                            .append(" V2=").append(vr.isVerifiedUsingV2Scheme())
                            .append(" V3=").append(vr.isVerifiedUsingV3Scheme()).append('\n');
                } catch (Exception ignored) {
                }
                try {
                    List<X509Certificate> certs = CertUtil.getCertificatesUnverified(apk);
                    if (certs != null && !certs.isEmpty()) {
                        sb.append("Cert SHA-256: ").append(CertUtil.getSha256(certs.get(0))).append('\n');
                    }
                } catch (Exception ignored) {
                }

                List<String> libs = new ArrayList<>();
                List<String> dexEntries = new ArrayList<>();
                try (ZipFile zf = new ZipFile(apk)) {
                    FileHeader manFh = zf.getFileHeader("AndroidManifest.xml");
                    if (manFh != null) {
                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        try (InputStream is = zf.getInputStream(manFh)) {
                            byte[] buf = new byte[16384];
                            int n;
                            while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
                        }
                        AndroidManifestBlock man = AndroidManifestBlock.load(new ByteArrayInputStream(bos.toByteArray()));
                        sb.append("Package: ").append(man.getPackageName())
                                .append(" | Version: ").append(man.getVersionName())
                                .append(" (").append(man.getVersionCode()).append(")\n");
                        sb.append("SDK: min=").append(man.getMinSdkVersion())
                                .append(" target=").append(man.getTargetSdkVersion()).append('\n');
                    }
                    for (FileHeader fh : zf.getFileHeaders()) {
                        if (fh == null || fh.isDirectory()) continue;
                        String n = fh.getFileName();
                        if (n == null) continue;
                        if (n.endsWith(".so")) libs.add(n + " (" + fh.getUncompressedSize() + " B)");
                        else if (n.startsWith("classes") && n.endsWith(".dex")) dexEntries.add(n + " (" + fh.getUncompressedSize() + " B)");
                    }
                }
                sb.append("\n=== DEX Files (").append(dexEntries.size()).append(") ===\n");
                for (String d : dexEntries) sb.append("• ").append(d).append('\n');
                sb.append("\n=== Native Libraries (").append(libs.size()).append(") ===\n");
                for (String l : libs) sb.append("• ").append(l).append('\n');

                ApkPatchAdvisor.AdviceReport advice = ApkPatchAdvisor.analyzeApk(apk);
                sb.append("\n=== Smart Patch Candidates ===\n");
                for (String f : advice.findings) sb.append("• ").append(f).append('\n');
                for (String c : advice.patchCandidates) sb.append("  -> ").append(c).append('\n');

                File dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                if (!dl.isDirectory()) dl.mkdirs();
                File out = FileUtils.getUnusedFile(new File(dl, apk.getName() + "_full_dump.txt"));
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                }
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> showTextPreview(activity, dialogUtil, "Saved: " + out.getName(), sb.toString()));
            } catch (Exception e) {
                pm.dismiss();
                new ErrorUtil(activity).showError(e);
            }
        });
    }

    private static void dumpDexCatalog(MainActivity activity, File apk) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Dumping DEX classes, methods & strings...");
        AppExecutors.io().execute(() -> {
            try {
                File dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                if (!dl.isDirectory()) dl.mkdirs();
                File out = FileUtils.getUnusedFile(new File(dl, apk.getName() + "_dex_dump.txt"));
                MultiDexContainer<? extends DexBackedDexFile> container = DexFileFactory.loadDexContainer(apk, null);
                int classCount = 0;
                int methodCount = 0;
                int strCount = 0;
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    for (String entryName : container.getDexEntryNames()) {
                        MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
                        if (entry == null) continue;
                        DexBackedDexFile dex = entry.getDexFile();
                        String header = "\n=== " + entryName + " ===\n";
                        fos.write(header.getBytes(StandardCharsets.UTF_8));
                        for (ClassDef cd : dex.getClasses()) {
                            classCount++;
                            StringBuilder cb = new StringBuilder();
                            cb.append("CLASS ").append(cd.getType()).append('\n');
                            for (Method m : cd.getMethods()) {
                                methodCount++;
                                cb.append("  M ").append(m.getName()).append('(');
                                List<? extends CharSequence> params = m.getParameterTypes();
                                for (int i = 0; i < params.size(); i++) cb.append(params.get(i));
                                cb.append(')').append(m.getReturnType()).append('\n');
                            }
                            fos.write(cb.toString().getBytes(StandardCharsets.UTF_8));
                        }
                        List<DexBackedStringReference> strs = dex.getStringReferences();
                        int maxStr = Math.min(strs.size(), 15000);
                        for (int i = 0; i < maxStr; i++) {
                            String s = strs.get(i).getString();
                            if (s != null && s.length() >= 4 && s.length() <= 300) {
                                strCount++;
                                fos.write(("  STR \"" + s.replace("\n", "\\n") + "\"\n").getBytes(StandardCharsets.UTF_8));
                            }
                        }
                    }
                }
                pm.dismiss();
                final String msg = String.format(Locale.ROOT,
                        "DEX Dump saved to Download/%s\nClasses: %d | Methods: %d | Strings: %d",
                        out.getName(), classCount, methodCount, strCount);
                AppExecutors.runOnUiIfAlive(activity, () -> Extensions.showMessage(activity, msg));
            } catch (Exception e) {
                pm.dismiss();
                new ErrorUtil(activity).showError(e);
            }
        });
    }

    private static void showTextPreview(MainActivity activity, DialogUtil dialogUtil, String title, String content) {
        TextView tv = new TextView(activity);
        tv.setText(content);
        tv.setTextIsSelectable(true);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(12);
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad, pad, pad);
        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);
        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle(title)
                .setView(sv)
                .setPositiveButton(android.R.string.ok, null)
                .create());
    }
}
