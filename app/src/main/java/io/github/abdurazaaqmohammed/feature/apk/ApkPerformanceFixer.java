package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;
import android.graphics.Typeface;
import android.os.Build;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.reandroid.app.AndroidManifest;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;
import com.reandroid.arsc.chunk.xml.ResXmlNode;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * APK Performance & Stability Fixer.
 *
 * <p>Diagnoses and repairs common causes of APK crashes, slow startup, and bloated
 * file size: uncompressed/alignment errors ({@code resources.arsc}, 16KB {@code .so}),
 * missing {@code android:exported} manifest attributes, broken split constraints,
 * unused ABI bloat, and verbose DEX debug line metadata.</p>
 */
public final class ApkPerformanceFixer {

    public static final class DiagnosticReport {
        public long inputBytes;
        public String alignmentIssue;
        public int missingExportedCount;
        public int splitArtifactCount;
        public int dexCount;
        public final Map<String, Long> abiBytes = new LinkedHashMap<>();
        public boolean hasOtherAbisBeyondDevice;
    }

    public static final class FixOptions {
        public boolean fixZipAndResourceAlignment = true;
        public boolean fixManifestBugs = true;
        public boolean slimUnusedAbis;
        public boolean trimDexDebugItems;
    }

    private ApkPerformanceFixer() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Analyzing APK performance & stability...");
        AppExecutors.io().execute(() -> {
            try {
                DiagnosticReport report = inspect(apk);
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> showDialog(activity, dialogUtil, apk, report));
            } catch (Exception e) {
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> new ErrorUtil(activity).showError(e));
            }
        });
    }

    public static DiagnosticReport inspect(File apk) throws Exception {
        DiagnosticReport r = new DiagnosticReport();
        r.inputBytes = apk.length();
        r.alignmentIssue = ApkZipAlignUtil.installIssue(apk, false);

        String devicePrimaryAbi = Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0
                ? Build.SUPPORTED_ABIS[0] : "arm64-v8a";

        try (ZipFile zip = new ZipFile(apk)) {
            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr != null) {
                try (InputStream is = zip.getInputStream(manHdr)) {
                    AndroidManifestBlock manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAll(is)));
                    ResXmlElement app = manifest.getApplicationElement();
                    if (app != null) {
                        for (ResXmlNode n : iterable(app)) {
                            if (n instanceof ResXmlElement el) {
                                String tag = el.getName();
                                if (("activity".equals(tag) || "service".equals(tag)
                                        || "receiver".equals(tag) || "provider".equals(tag))
                                        && hasIntentFilter(el)
                                        && el.searchAttributeByResourceId(AndroidManifest.ID_exported) == null
                                        && el.searchAttributeByName(AndroidManifest.NAME_exported) == null) {
                                    r.missingExportedCount++;
                                }
                            }
                            if (n instanceof ResXmlElement el && "meta-data".equals(el.getName())) {
                                ResXmlAttribute na = el.searchAttributeByName("name");
                                String nv = na != null ? na.getValueAsString() : null;
                                if (nv != null && (nv.contains("requiredSplitTypes")
                                        || nv.contains("splitTypes")
                                        || "com.android.vending.splits.required".equals(nv))) {
                                    r.splitArtifactCount++;
                                }
                            }
                        }
                    }
                }
            }

            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory() || fh.getFileName() == null) continue;
                String name = fh.getFileName();
                if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    r.dexCount++;
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    String[] parts = name.split("/");
                    if (parts.length >= 3) {
                        String abi = parts[1];
                        r.abiBytes.merge(abi, fh.getUncompressedSize(), Long::sum);
                        if (!abi.equals(devicePrimaryAbi) && !abi.equals("armeabi-v7a")) {
                            r.hasOtherAbisBeyondDevice = true;
                        }
                    }
                }
            }
        }
        return r;
    }

    private static void showDialog(MainActivity activity, DialogUtil dialogUtil, File apk, DiagnosticReport r) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(16 * d);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad / 2, pad, pad / 2);

        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.US, "APK Size: %.2f MB | DEX count: %d\n", r.inputBytes / (1024f * 1024f), r.dexCount));
        sb.append("ZIP / 16KB Alignment: ").append(r.alignmentIssue == null ? "OK" : r.alignmentIssue).append("\n");
        sb.append("Missing android:exported: ").append(r.missingExportedCount)
                .append(" | Split flags: ").append(r.splitArtifactCount).append("\n");
        if (!r.abiBytes.isEmpty()) {
            sb.append("Native ABIs:");
            for (Map.Entry<String, Long> e : r.abiBytes.entrySet()) {
                sb.append(String.format(Locale.US, " %s(%.1fMB)", e.getKey(), e.getValue() / (1024f * 1024f)));
            }
            sb.append('\n');
        }

        TextView tv = new TextView(activity);
        tv.setText(sb.toString());
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(12);
        tv.setPadding(0, 0, 0, Math.round(8 * d));
        root.addView(tv);

        CheckBox cbAlign = new CheckBox(activity);
        cbAlign.setText("Fix resources.arsc & 4B/16KB ZIP alignment (Fixes crash/install errors)");
        cbAlign.setChecked(true);
        root.addView(cbAlign);

        CheckBox cbManifest = new CheckBox(activity);
        cbManifest.setText("Repair missing android:exported & broken split flags");
        cbManifest.setChecked(r.missingExportedCount > 0 || r.splitArtifactCount > 0);
        root.addView(cbManifest);

        CheckBox cbAbi = new CheckBox(activity);
        String keepAbi = Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0
                ? Build.SUPPORTED_ABIS[0] : "arm64-v8a";
        cbAbi.setText("Slim unused ABIs (keep " + keepAbi + " + armeabi-v7a only)");
        cbAbi.setChecked(r.abiBytes.size() > 1);
        root.addView(cbAbi);

        CheckBox cbDexTrim = new CheckBox(activity);
        cbDexTrim.setText("Trim DEX debug line/source metadata safely (Faster load, smaller DEX)");
        cbDexTrim.setChecked(false);
        root.addView(cbDexTrim);

        ScrollView sv = new ScrollView(activity);
        sv.addView(root);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("APK Performance & Stability Fixer")
                .setView(sv)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton("Optimize & Sign", (dlg, which) -> {
                    FixOptions opts = new FixOptions();
                    opts.fixZipAndResourceAlignment = cbAlign.isChecked();
                    opts.fixManifestBugs = cbManifest.isChecked();
                    opts.slimUnusedAbis = cbAbi.isChecked();
                    opts.trimDexDebugItems = cbDexTrim.isChecked();
                    runFixer(activity, apk, opts);
                })
                .show());
    }

    private static void runFixer(MainActivity activity, File apk, FixOptions opts) {
        SignWrapper.requireAuth(activity, sw -> {
            ProgressManager pm = new ProgressManager(activity, true).show();
            pm.setText("Optimizing APK & fixing issues...");
            AppExecutors.io().execute(() -> {
                File workDir = new File(activity.getCacheDir(), "perffix_" + System.nanoTime());
                File unsigned = null;
                try {
                    if (!workDir.mkdirs() && !workDir.isDirectory()) {
                        throw new IOException("Cannot create temp workspace");
                    }
                    Map<String, File> replacements = new HashMap<>();
                    Set<String> skip = new HashSet<>();
                    StringBuilder note = new StringBuilder();

                    String primaryAbi = Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0
                            ? Build.SUPPORTED_ABIS[0] : "arm64-v8a";

                    try (ZipFile zip = new ZipFile(apk)) {
                        if (opts.fixManifestBugs) {
                            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
                            if (manHdr != null) {
                                AndroidManifestBlock manifest;
                                try (InputStream is = zip.getInputStream(manHdr)) {
                                    manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAll(is)));
                                }
                                boolean changed = fixManifestIssues(manifest, note);
                                if (changed) {
                                    manifest.refresh();
                                    File outMan = new File(workDir, "AndroidManifest.xml");
                                    manifest.writeBytes(outMan);
                                    replacements.put("AndroidManifest.xml", outMan);
                                }
                            }
                        }

                        if (opts.slimUnusedAbis) {
                            int removedAbis = 0;
                            for (FileHeader fh : zip.getFileHeaders()) {
                                if (fh == null || fh.isDirectory() || fh.getFileName() == null) continue;
                                String name = fh.getFileName();
                                if (name.startsWith("lib/") && name.endsWith(".so")) {
                                    String[] parts = name.split("/");
                                    if (parts.length >= 3) {
                                        String abi = parts[1];
                                        if (!abi.equals(primaryAbi) && !abi.equals("armeabi-v7a")) {
                                            skip.add(name);
                                            removedAbis++;
                                        }
                                    }
                                }
                            }
                            if (removedAbis > 0) note.append("Slimmed ").append(removedAbis).append(" unused .so files; ");
                        }

                        if (opts.trimDexDebugItems) {
                            int trimmedDex = 0;
                            for (FileHeader fh : zip.getFileHeaders()) {
                                if (fh == null || fh.isDirectory() || fh.getFileName() == null) continue;
                                String name = fh.getFileName();
                                if (!name.startsWith("classes") || !name.endsWith(".dex") || name.contains("/")) continue;
                                File dexIn = new File(workDir, name);
                                try (InputStream is = zip.getInputStream(fh);
                                     FileOutputStream fos = new FileOutputStream(dexIn)) {
                                    byte[] buf = new byte[32768];
                                    int n;
                                    while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                                }
                                File dexOut = new File(workDir, "trim_" + name);
                                if (trimDexDebugMetadata(dexIn, dexOut)) {
                                    replacements.put(name, dexOut);
                                    trimmedDex++;
                                }
                            }
                            if (trimmedDex > 0) note.append("Trimmed debug metadata in ").append(trimmedDex).append(" dex files; ");
                        }
                    }

                    unsigned = new File(workDir, "perffix_unsigned.apk");
                    ApkZipAlignUtil.rebuildApk(apk, unsigned, replacements, null, null, skip, false);

                    String base = apk.getName().replaceFirst("(?i)\\.apk$", "");
                    File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(), base + "_optimized_signed.apk"));
                    sw.signApk(unsigned, signed);

                    long savedKb = Math.max(0L, (apk.length() - signed.length()) / 1024L);
                    String sum = (note.length() > 0 ? note.toString() : "Re-aligned & re-signed; ")
                            + "Saved " + savedKb + " KB";
                    PatchAuditLog.record(activity, signed.getName(), "PERF_FIXER", sum,
                            "Source APK: " + apk.getName() + "\nResult: " + sum);

                    pm.dismiss();
                    AppExecutors.runOnUiIfAlive(activity, () -> {
                        Extensions.showMessage(activity, "Saved " + signed.getName() + " (" + sum + ")");
                        activity.refreshAllPanes();
                    });
                } catch (Exception e) {
                    pm.dismiss();
                    AppExecutors.runOnUiIfAlive(activity, () -> new ErrorUtil(activity).showError(e));
                } finally {
                    if (unsigned != null && unsigned.exists()) unsigned.delete();
                    deleteDir(workDir);
                }
            });
        });
    }

    private static boolean fixManifestIssues(AndroidManifestBlock manifest, StringBuilder note) {
        ResXmlElement app = manifest.getApplicationElement();
        if (app == null) return false;
        int fixedExported = 0;
        List<ResXmlElement> toRemove = new ArrayList<>();
        for (ResXmlNode n : iterable(app)) {
            if (!(n instanceof ResXmlElement el)) continue;
            String tag = el.getName();
            if (("activity".equals(tag) || "service".equals(tag)
                    || "receiver".equals(tag) || "provider".equals(tag))
                    && hasIntentFilter(el)
                    && el.searchAttributeByResourceId(AndroidManifest.ID_exported) == null
                    && el.searchAttributeByName(AndroidManifest.NAME_exported) == null) {
                el.getOrCreateAndroidAttribute(AndroidManifest.NAME_exported, AndroidManifest.ID_exported)
                        .setValueAsBoolean("activity".equals(tag));
                fixedExported++;
            } else if ("meta-data".equals(tag)) {
                ResXmlAttribute na = el.searchAttributeByName("name");
                String nv = na != null ? na.getValueAsString() : null;
                if ("com.android.vending.splits.required".equals(nv)) {
                    toRemove.add(el);
                }
            }
        }
        for (ResXmlElement rm : toRemove) app.remove(rm);
        if (fixedExported > 0) note.append("Fixed ").append(fixedExported).append(" missing exported; ");
        if (!toRemove.isEmpty()) note.append("Removed ").append(toRemove.size()).append(" split flags; ");
        return fixedExported > 0 || !toRemove.isEmpty();
    }

    private static boolean trimDexDebugMetadata(File dexIn, File dexOut) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        int classesModified = 0;
        for (ClassDef cd : dex.getClasses()) {
            String t = cd.getType();
            if (t.startsWith("Landroid/") || t.startsWith("Landroidx/") || t.startsWith("Ljava/") || t.startsWith("Lkotlin/")) {
                pool.internClass(cd);
                continue;
            }
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();
            boolean changed = false;
            for (Method m : cd.getDirectMethods()) {
                Method stripped = stripDebugItems(m);
                if (stripped != m) changed = true;
                direct.add(stripped);
            }
            for (Method m : cd.getVirtualMethods()) {
                Method stripped = stripDebugItems(m);
                if (stripped != m) changed = true;
                virtual.add(stripped);
            }
            if (changed || cd.getSourceFile() != null) {
                classesModified++;
                pool.internClass(new ImmutableClassDef(
                        cd.getType(), cd.getAccessFlags(), cd.getSuperclass(),
                        cd.getInterfaces(), null, cd.getAnnotations(),
                        cd.getStaticFields(), cd.getInstanceFields(), direct, virtual));
            } else {
                pool.internClass(cd);
            }
        }
        if (classesModified == 0) return false;
        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        try (FileOutputStream fos = new FileOutputStream(dexOut)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return true;
    }

    private static Method stripDebugItems(Method m) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null || !impl.getDebugItems().iterator().hasNext()) return m;
        ImmutableMethodImplementation cleanImpl = new ImmutableMethodImplementation(
                impl.getRegisterCount(),
                impl.getInstructions(),
                impl.getTryBlocks(),
                null);
        return new ImmutableMethod(
                m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), cleanImpl);
    }

    private static boolean hasIntentFilter(ResXmlElement el) {
        for (ResXmlNode n : iterable(el)) {
            if (n instanceof ResXmlElement c && "intent-filter".equals(c.getName())) return true;
        }
        return false;
    }

    private static Iterable<ResXmlNode> iterable(ResXmlElement el) {
        return el::iterator;
    }

    private static byte[] readAll(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static void deleteDir(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] children = dir.listFiles();
        if (children != null) {
            for (File c : children) deleteDir(c);
        }
        dir.delete();
    }
}
