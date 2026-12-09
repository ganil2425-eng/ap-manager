package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;
import android.widget.CheckBox;
import android.widget.LinearLayout;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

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
 * Removes Google Play PairIP integrity/license checks and Play Split-APK
 * requirements ({@code com.android.vending.splits}, {@code stamp-cert-sha256},
 * {@code libpairipcore.so}, and {@code com.pairip.*} DEX/manifest checks).
 */
public final class ApkPairipSplitCleaner {

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_ENABLED = 0x0101000e;

    private static final Set<String> SPLIT_META_NAMES = new HashSet<>(Arrays.asList(
            "com.android.vending.splits",
            "com.android.vending.splits.required",
            "com.android.vending.derived.apk.id",
            "com.android.stamp.source",
            "com.android.stamp.type",
            "com.android.dynamic.apk.fused.modules"
    ));

    public static final class Options {
        public boolean stripSplitMetadata = true;
        public boolean removePairipFiles = true;
        public boolean bypassPairipDexChecks = true;
        public boolean disablePairipComponents = true;
        public boolean preserveVmRuntimeIfUsed = false;
    }

    public static final class Result {
        public final File outputApk;
        public final int filesRemoved;
        public final int dexMethodsPatched;
        public final int manifestEdits;

        Result(File outputApk, int filesRemoved, int dexMethodsPatched, int manifestEdits) {
            this.outputApk = outputApk;
            this.filesRemoved = filesRemoved;
            this.dexMethodsPatched = dexMethodsPatched;
            this.manifestEdits = manifestEdits;
        }
    }

    private ApkPairipSplitCleaner() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad / 2, pad, pad / 2);

        CheckBox cbSplit = new CheckBox(activity);
        cbSplit.setText(R.string.pairip_opt_split_meta);
        cbSplit.setChecked(true);
        layout.addView(cbSplit);

        CheckBox cbFiles = new CheckBox(activity);
        cbFiles.setText(R.string.pairip_opt_files);
        cbFiles.setChecked(true);
        layout.addView(cbFiles);

        CheckBox cbDex = new CheckBox(activity);
        cbDex.setText(R.string.pairip_opt_dex);
        cbDex.setChecked(true);
        layout.addView(cbDex);

        CheckBox cbComp = new CheckBox(activity);
        cbComp.setText(R.string.pairip_opt_components);
        cbComp.setChecked(true);
        layout.addView(cbComp);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle(R.string.pairip_split_remove)
                .setView(layout)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.apply, (d, w) -> {
                    Options opts = new Options();
                    opts.stripSplitMetadata = cbSplit.isChecked();
                    opts.removePairipFiles = cbFiles.isChecked();
                    opts.bypassPairipDexChecks = cbDex.isChecked();
                    opts.disablePairipComponents = cbComp.isChecked();
                    if (!opts.stripSplitMetadata && !opts.removePairipFiles
                            && !opts.bypassPairipDexChecks && !opts.disablePairipComponents) {
                        return;
                    }
                    SignWrapper.requireAuth(activity, sw -> {
                        ProgressManager pm = new ProgressManager(activity, true).show();
                        pm.setText(activity.getString(R.string.pairip_split_remove));
                        AppExecutors.io().execute(() -> {
                            File unsigned = null;
                            try {
                                Result res = cleanApk(activity, apk, opts);
                                int total = res.filesRemoved + res.dexMethodsPatched + res.manifestEdits;
                                if (total == 0 || res.outputApk == null) {
                                    pm.dismiss();
                                    AppExecutors.runOnUiIfAlive(activity, () ->
                                            Extensions.showMessage(activity, R.string.pairip_none_found));
                                    return;
                                }
                                unsigned = res.outputApk;
                                File targetToSign = unsigned;
                                File sigKilled = null;
                                try {
                                    // Always inject PMS signature hook when PairIP native VM runtime or
                                    // PairIP classes were patched, preserving original certificate + orig APK path.
                                    sigKilled = ApkSignatureKillEngine.killSignatureVerificationFromOriginal(
                                            activity, apk, unsigned, true);
                                    if (sigKilled != null && sigKilled.isFile()) {
                                        targetToSign = sigKilled;
                                    }
                                } catch (Throwable ignored) {
                                }
                                File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(),
                                        apk.getName().replaceFirst("(?i)\\.apk$", "") + "_nopairip_signed.apk"));
                                sw.signApk(targetToSign, signed);
                                if (sigKilled != null && sigKilled.exists()) sigKilled.delete();
                                if (unsigned != null && unsigned.exists()) unsigned.delete();
                                pm.dismiss();
                                AppExecutors.runOnUiIfAlive(activity, () -> {
                                    Extensions.showMessage(activity, activity.getString(
                                            R.string.pairip_done,
                                            res.filesRemoved, res.dexMethodsPatched, res.manifestEdits, signed.getName()));
                                    activity.refreshAllPanes();
                                });
                            } catch (Exception e) {
                                if (unsigned != null && unsigned.exists()) unsigned.delete();
                                pm.dismiss();
                                new ErrorUtil(activity).showError(e);
                            }
                        });
                    });
                })
                .show());
    }

    public static Result cleanApk(Context context, File inputApk, Options opts) throws Exception {
        if (context == null || inputApk == null || !inputApk.isFile()) {
            throw new IOException("Invalid APK file");
        }
        File workDir = new File(context.getCacheDir(), "pairip_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }

        Set<String> skipEntries = new HashSet<>();
        Map<String, File> replacements = new HashMap<>();
        int dexPatched = 0;
        int manifestEdits = 0;

        try (ZipFile zip = new ZipFile(inputApk)) {
            boolean usesPairipVm = opts.preserveVmRuntimeIfUsed && hasPairipVmRuntime(zip);
            for (FileHeader fh : zip.getFileHeaders()) {
                String name = fh.getFileName();
                if (name == null) continue;
                String lower = name.toLowerCase(Locale.ROOT);
                if (opts.removePairipFiles && !usesPairipVm && (lower.endsWith("/libpairipcore.so")
                        || lower.endsWith("/libpairip.so")
                        || lower.startsWith("assets/pairip"))) {
                    skipEntries.add(name);
                    continue;
                }
                if ((opts.removePairipFiles || opts.stripSplitMetadata) && "stamp-cert-sha256".equals(lower)) {
                    skipEntries.add(name);
                    continue;
                }
                if (opts.bypassPairipDexChecks && name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    File dexIn = new File(workDir, name);
                    try (InputStream is = zip.getInputStream(fh);
                         FileOutputStream fos = new FileOutputStream(dexIn)) {
                        byte[] buf = new byte[32768];
                        int n;
                        while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                    }
                    File dexOut = new File(workDir, "clean_" + name);
                    int patched = patchPairipDex(dexIn, dexOut);
                    if (patched > 0) {
                        dexPatched += patched;
                        replacements.put(name, dexOut);
                    }
                }
            }

            if (opts.stripSplitMetadata || opts.disablePairipComponents) {
                File patchedMan = new File(workDir, "AndroidManifest.xml");
                manifestEdits = cleanManifest(zip, opts, patchedMan);
                if (manifestEdits > 0) {
                    replacements.put("AndroidManifest.xml", patchedMan);
                }
            }

            if (skipEntries.isEmpty() && dexPatched == 0 && manifestEdits == 0) {
                return new Result(null, 0, 0, 0);
            }

            String base = inputApk.getName().replaceFirst("(?i)\\.apk$", "");
            File outApk = FileUtils.getUnusedFile(new File(inputApk.getParentFile(), base + "_nopairip.apk"));
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, null, skipEntries);
            return new Result(outApk, skipEntries.size(), dexPatched, manifestEdits);
        } finally {
            deleteDir(workDir);
        }
    }

    private static boolean hasPairipVmRuntime(ZipFile zip) {
        try {
            for (FileHeader fh : zip.getFileHeaders()) {
                String name = fh != null ? fh.getFileName() : null;
                if (name == null) continue;
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.startsWith("assets/pairip/") || lower.endsWith("/libpairipcore.so")) {
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static int patchPairipDex(File dexIn, File dexOut) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        int patched = 0;

        for (ClassDef cd : dex.getClasses()) {
            String type = cd.getType();
            if (!type.startsWith("Lcom/pairip/")) {
                pool.internClass(cd);
                continue;
            }
            boolean classModified = false;
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();

            for (Method m : cd.getDirectMethods()) {
                Method pm = stubPairipMethodIfCheck(m);
                if (pm != m) {
                    classModified = true;
                    patched++;
                }
                direct.add(pm);
            }
            for (Method m : cd.getVirtualMethods()) {
                Method pm = stubPairipMethodIfCheck(m);
                if (pm != m) {
                    classModified = true;
                    patched++;
                }
                virtual.add(pm);
            }

            if (classModified) {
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

    private static Method stubPairipMethodIfCheck(Method m) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return m;
        String name = m.getName();
        String cls = m.getDefiningClass();
        String lowerName = name.toLowerCase(Locale.ROOT);
        boolean isCheckClass = cls.contains("SignatureCheck")
                || cls.contains("LicenseClient")
                || cls.contains("StartupUtility")
                || cls.contains("AppCheck")
                || cls.contains("Integrity");
        boolean isPairipCheck = (isCheckClass && (lowerName.contains("verify")
                || lowerName.contains("check")
                || lowerName.contains("license")
                || lowerName.contains("integrity")
                || lowerName.contains("validate")
                || lowerName.contains("connect")
                || lowerName.contains("initialize")
                || lowerName.contains("processresponse")
                || lowerName.contains("handleerror")
                || lowerName.contains("showerror")
                || lowerName.equals("run")))
                || "verifyIntegrity".equals(name)
                || "connectToLicensingService".equals(name)
                || "initializeLicenseCheck".equals(name)
                || "processResponse".equals(name);
        if (!isPairipCheck || "<init>".equals(name) || "<clinit>".equals(name)) {
            return m;
        }
        int paramRegs = computeParameterRegisterWords(m);
        String ret = m.getReturnType();
        if ("V".equals(ret)) {
            MutableMethodImplementation mut = new MutableMethodImplementation(Math.max(1, paramRegs));
            mut.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            return new ImmutableMethod(
                    m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                    m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
        }
        if ("Z".equals(ret)) {
            MutableMethodImplementation mut = new MutableMethodImplementation(paramRegs + 1);
            mut.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 1));
            mut.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            return new ImmutableMethod(
                    m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                    m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
        }
        if ("I".equals(ret)) {
            MutableMethodImplementation mut = new MutableMethodImplementation(paramRegs + 1);
            mut.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
            mut.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            return new ImmutableMethod(
                    m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                    m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
        }
        return m;
    }

    private static int computeParameterRegisterWords(Method m) {
        int words = (m.getAccessFlags() & com.android.tools.smali.dexlib2.AccessFlags.STATIC.getValue()) != 0 ? 0 : 1;
        for (com.android.tools.smali.dexlib2.iface.MethodParameter p : m.getParameters()) {
            String t = p.getType();
            words += ("J".equals(t) || "D".equals(t)) ? 2 : 1;
        }
        return words;
    }

    private static int cleanManifest(ZipFile zip, Options opts, File out) throws Exception {
        FileHeader fh = zip.getFileHeader("AndroidManifest.xml");
        if (fh == null) return 0;
        AndroidManifestBlock manifest;
        try (InputStream is = zip.getInputStream(fh)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
            manifest = AndroidManifestBlock.load(new ByteArrayInputStream(bos.toByteArray()));
        }

        int edits = 0;
        ResXmlElement app = manifest.getApplicationElement();
        if (app != null) {
            if (opts.stripSplitMetadata) {
                ResXmlAttribute splitReq = app.searchAttributeByName("isSplitRequired");
                if (splitReq != null) {
                    app.removeAttribute(splitReq);
                    edits++;
                }
            }

            List<ResXmlElement> metaToRemove = new ArrayList<>();
            for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                ResXmlElement el = it.next();
                String tag = el.getName();
                ResXmlAttribute nameAttr = el.searchAttributeByResourceId(ATTR_NAME);
                String name = nameAttr != null ? nameAttr.getValueAsString() : null;
                if (name == null) continue;

                if (opts.stripSplitMetadata && "meta-data".equals(tag) && SPLIT_META_NAMES.contains(name)) {
                    metaToRemove.add(el);
                } else if (opts.disablePairipComponents
                        && ("activity".equals(tag) || "provider".equals(tag) || "service".equals(tag) || "receiver".equals(tag))
                        && name.startsWith("com.pairip.")) {
                    el.getOrCreateAndroidAttribute("enabled", ATTR_ENABLED).setValueAsBoolean(false);
                    edits++;
                }
            }
            for (ResXmlElement meta : metaToRemove) {
                app.remove(meta);
                edits++;
            }
        }

        if (opts.stripSplitMetadata) {
            ResXmlAttribute rootSplit = manifest.getManifestElement().searchAttributeByName("isSplitRequired");
            if (rootSplit != null) {
                manifest.getManifestElement().removeAttribute(rootSplit);
                edits++;
            }
        }

        if (edits > 0) {
            manifest.refresh();
            manifest.writeBytes(out);
        }
        return edits;
    }

    private static void deleteDir(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] children = dir.listFiles();
        if (children != null) {
            for (File c : children) {
                if (c.isDirectory()) deleteDir(c);
                else c.delete();
            }
        }
        dir.delete();
    }
}
