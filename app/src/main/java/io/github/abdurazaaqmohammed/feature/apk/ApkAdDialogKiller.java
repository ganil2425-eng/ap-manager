package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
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
import java.util.Map;

import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;

/**
 * MT-style Ad SDK & Nag Dialog Killer for APK DEX files.
 *
 * <p>Replaces void ad-loading / ad-displaying / dialog-showing invocations with {@code nop}
 * across all {@code classes*.dex} entries in an APK, preserving register validity.
 */
public final class ApkAdDialogKiller {

    public static final class Options {
        public boolean killAdMob = true;
        public boolean killOtherAdSdks = true;
        public boolean killAlertDialogs = false;
    }

    public static final class Result {
        public final File outputApk;
        public final int dexFilesModified;
        public final int callsNeutralized;

        Result(File outputApk, int dexFilesModified, int callsNeutralized) {
            this.outputApk = outputApk;
            this.dexFilesModified = dexFilesModified;
            this.callsNeutralized = callsNeutralized;
        }
    }

    private static final String[] ADMOB_PREFIXES = {
            "Lcom/google/android/gms/ads/",
            "Lcom/google/ads/"
    };

    private static final String[] OTHER_AD_PREFIXES = {
            "Lcom/unity3d/ads/",
            "Lcom/applovin/",
            "Lcom/ironsource/",
            "Lcom/facebook/ads/",
            "Lcom/vungle/",
            "Lcom/startapp/",
            "Lcom/chartboost/",
            "Lcom/mopub/",
            "Lcom/bytedance/sdk/openadsdk/"
    };

    private static final String[] AD_VOID_METHODS = {
            "loadAd", "loadBanner", "loadNativeAd", "loadInterstitial", "showInterstitial", "initialize"
    };

    private static boolean hasListenerOrCallbackParam(MethodReference mr) {
        if (mr == null) return false;
        for (CharSequence p : mr.getParameterTypes()) {
            String ps = p.toString().toLowerCase(java.util.Locale.ROOT);
            if (ps.contains("listener") || ps.contains("callback") || ps.contains("reward")
                    || ps.contains("runnable") || ps.contains("handler") || ps.contains("function")) {
                return true;
            }
        }
        return false;
    }

    private ApkAdDialogKiller() {}

    public static Result processApk(Context context, File inputApk, Options opts) throws Exception {
        if (context == null || inputApk == null || !inputApk.isFile()) {
            throw new IOException("Invalid APK file");
        }
        File workDir = new File(context.getCacheDir(), "adkill_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }
        int dexChanged = 0;
        int totalCalls = 0;
        Map<String, File> replacements = new HashMap<>();

        try (ZipFile zip = new ZipFile(inputApk)) {
            List<FileHeader> headers = zip.getFileHeaders();
            for (FileHeader fh : headers) {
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
                int neutralized = patchDex(dexIn, dexOut, opts);
                if (neutralized > 0) {
                    dexChanged++;
                    totalCalls += neutralized;
                    replacements.put(name, dexOut);
                }
            }

            if (totalCalls == 0) {
                return new Result(null, 0, 0);
            }
            String base = inputApk.getName().replaceFirst("(?i)\\.apk$", "");
            File outApk = FileUtils.getUnusedFile(new File(inputApk.getParentFile(), base + "_noads.apk"));
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, null, null);
            return new Result(outApk, dexChanged, totalCalls);
        } finally {
            deleteDir(workDir);
        }
    }

    private static int patchDex(File dexIn, File dexOut, Options opts) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        int neutralized = 0;

        for (ClassDef cd : dex.getClasses()) {
            String type = cd.getType();
            boolean skipClass = type.startsWith("Landroid/") || type.startsWith("Landroidx/")
                    || type.startsWith("Lcom/google/android/material/");

            boolean modified = false;
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();

            for (Method m : cd.getDirectMethods()) {
                int[] count = {0};
                Method patched = skipClass ? m : patchMethod(m, opts, count);
                if (count[0] > 0) {
                    modified = true;
                    neutralized += count[0];
                }
                direct.add(patched);
            }
            for (Method m : cd.getVirtualMethods()) {
                int[] count = {0};
                Method patched = skipClass ? m : patchMethod(m, opts, count);
                if (count[0] > 0) {
                    modified = true;
                    neutralized += count[0];
                }
                virtual.add(patched);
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

        if (neutralized == 0) return 0;

        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        try (FileOutputStream fos = new FileOutputStream(dexOut)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return neutralized;
    }

    private static Method patchMethod(Method m, Options opts, int[] countOut) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return m;

        List<Integer> targetIndices = new ArrayList<>();
        int idx = 0;
        for (Instruction inst : impl.getInstructions()) {
            if (isTargetInvoke(inst, opts)) {
                targetIndices.add(idx);
            }
            idx++;
        }
        if (targetIndices.isEmpty()) return m;

        MutableMethodImplementation mut = new MutableMethodImplementation(impl);
        List<BuilderInstruction> instrs = mut.getInstructions();
        for (int pos : targetIndices) {
            if (pos >= 0 && pos < instrs.size()) {
                mut.replaceInstruction(pos, new BuilderInstruction10x(Opcode.NOP));
                countOut[0]++;
            }
        }

        return new ImmutableMethod(
                m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
    }

    private static boolean isTargetInvoke(Instruction inst, Options opts) {
        Opcode op = inst.getOpcode();
        if (op != Opcode.INVOKE_VIRTUAL && op != Opcode.INVOKE_STATIC
                && op != Opcode.INVOKE_INTERFACE && op != Opcode.INVOKE_VIRTUAL_RANGE
                && op != Opcode.INVOKE_STATIC_RANGE && op != Opcode.INVOKE_INTERFACE_RANGE) {
            return false;
        }
        if (!(inst instanceof ReferenceInstruction ri)) return false;
        if (!(ri.getReference() instanceof MethodReference mr)) return false;
        // Only strip void-returning invocations so downstream move-result registers stay valid.
        if (!"V".equals(mr.getReturnType())) return false;

        String owner = mr.getDefiningClass();
        String name = mr.getName();
        // Never NOP calls accepting callbacks/listeners, otherwise UI buttons waiting on callbacks stop responding.
        if (hasListenerOrCallbackParam(mr)) return false;

        if (opts.killAdMob) {
            for (String prefix : ADMOB_PREFIXES) {
                if (owner.startsWith(prefix) && isAdMethod(name)) return true;
            }
        }
        if (opts.killOtherAdSdks) {
            for (String prefix : OTHER_AD_PREFIXES) {
                if (owner.startsWith(prefix) && isAdMethod(name)) return true;
            }
        }
        if (opts.killAlertDialogs && "show".equals(name)) {
            if ("Landroid/app/Dialog;".equals(owner)
                    || "Landroid/app/AlertDialog;".equals(owner)
                    || "Landroidx/appcompat/app/AlertDialog;".equals(owner)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isAdMethod(String name) {
        for (String m : AD_VOID_METHODS) {
            if (m.equals(name)) return true;
        }
        return false;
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
