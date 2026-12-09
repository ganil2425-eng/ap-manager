package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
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
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import mpmanager.str.StrDec;

/**
 * Encrypts Dalvik {@code const-string} literals in target APK packages and injects
 * {@link mpmanager.str.StrDec} into a new {@code classesN.dex} for runtime decoding.
 */
public final class DexStringEncryptor {

    private static final String DECODER_DESCRIPTOR = "Lmpmanager/str/StrDec;";
    private static final String DECODER_PREFIX = "Lmpmanager/str/";

    private static final MethodReference DECODE_METHOD = new ImmutableMethodReference(
            DECODER_DESCRIPTOR,
            "d",
            Collections.singletonList("Ljava/lang/String;"),
            "Ljava/lang/String;");

    public static final class Result {
        public final File outputApk;
        public final int stringsEncrypted;

        Result(File outputApk, int stringsEncrypted) {
            this.outputApk = outputApk;
            this.stringsEncrypted = stringsEncrypted;
        }
    }

    private DexStringEncryptor() {}

    public static Result encryptApkStrings(Context context, File inputApk, String packagePrefix, int minLen)
            throws Exception {
        if (context == null || inputApk == null || !inputApk.isFile()) {
            throw new IOException("Invalid APK file");
        }
        String ownApkPath = context.getApplicationInfo().sourceDir;
        if (ownApkPath == null) throw new IOException("Cannot locate MP-Manager APK");

        String normalizedPrefix = normalizeClassPrefix(packagePrefix);
        int effectiveMinLen = Math.max(1, minLen);

        File workDir = new File(context.getCacheDir(), "strenc_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }

        int totalEncrypted = 0;
        Map<String, File> replacements = new HashMap<>();
        Map<String, File> additions = new HashMap<>();

        try (ZipFile zip = new ZipFile(inputApk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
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
                File dexOut = new File(workDir, "enc_" + name);
                int count = encryptDex(dexIn, dexOut, normalizedPrefix, effectiveMinLen);
                if (count > 0) {
                    totalEncrypted += count;
                    replacements.put(name, dexOut);
                }
            }

            if (totalEncrypted == 0) {
                return new Result(null, 0);
            }

            File decoderDex = buildDecoderDex(new File(ownApkPath), workDir);
            String nextDex = DocumentsProviderInjector.nextDexName(inputApk);
            additions.put(nextDex, decoderDex);

            String base = inputApk.getName().replaceFirst("(?i)\\.apk$", "");
            File outApk = FileUtils.getUnusedFile(new File(inputApk.getParentFile(), base + "_strenc.apk"));
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, additions, null);
            return new Result(outApk, totalEncrypted);
        } finally {
            deleteDir(workDir);
        }
    }

    private static String normalizeClassPrefix(String raw) {
        if (raw == null) return "";
        String t = raw.trim().replace('.', '/');
        if (t.isEmpty()) return "";
        if (!t.startsWith("L")) t = "L" + t;
        return t;
    }

    private static boolean shouldProcessClass(String type, String prefix) {
        if (type == null) return false;
        if (type.startsWith(DECODER_PREFIX) || type.startsWith("Lmpmanager/")) return false;
        if (type.startsWith("Landroid/") || type.startsWith("Landroidx/")
                || type.startsWith("Ljava/") || type.startsWith("Ljavax/")
                || type.startsWith("Lkotlin/") || type.startsWith("Lkotlinx/")
                || type.startsWith("Lcom/google/android/material/")) {
            return false;
        }
        return prefix.isEmpty() || type.startsWith(prefix);
    }

    private static int encryptDex(File dexIn, File dexOut, String prefix, int minLen) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        int encryptedCount = 0;

        for (ClassDef cd : dex.getClasses()) {
            if (!shouldProcessClass(cd.getType(), prefix)) {
                pool.internClass(cd);
                continue;
            }
            boolean modified = false;
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();

            for (Method m : cd.getDirectMethods()) {
                int[] count = {0};
                Method pm = encryptMethod(m, minLen, count);
                if (count[0] > 0) {
                    modified = true;
                    encryptedCount += count[0];
                }
                direct.add(pm);
            }
            for (Method m : cd.getVirtualMethods()) {
                int[] count = {0};
                Method pm = encryptMethod(m, minLen, count);
                if (count[0] > 0) {
                    modified = true;
                    encryptedCount += count[0];
                }
                virtual.add(pm);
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

        if (encryptedCount == 0) return 0;

        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        try (FileOutputStream fos = new FileOutputStream(dexOut)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return encryptedCount;
    }

    private static Method encryptMethod(Method m, int minLen, int[] countOut) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return m;

        List<Integer> positions = new ArrayList<>();
        int idx = 0;
        for (Instruction inst : impl.getInstructions()) {
            Opcode op = inst.getOpcode();
            if ((op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO)
                    && inst instanceof OneRegisterInstruction ori
                    && inst instanceof ReferenceInstruction ri
                    && ri.getReference() instanceof StringReference sr) {
                int reg = ori.getRegisterA();
                String val = sr.getString();
                if (reg >= 0 && reg <= 15 && val != null && val.length() >= minLen) {
                    positions.add(idx);
                }
            }
            idx++;
        }
        if (positions.isEmpty()) return m;

        MutableMethodImplementation mut = new MutableMethodImplementation(impl);
        // Process in reverse order so instruction indices remain valid as we insert invoke+move-result.
        for (int i = positions.size() - 1; i >= 0; i--) {
            int pos = positions.get(i);
            BuilderInstruction orig = mut.getInstructions().get(pos);
            if (!(orig instanceof OneRegisterInstruction ori)
                    || !(orig instanceof ReferenceInstruction ri)
                    || !(ri.getReference() instanceof StringReference sr)) {
                continue;
            }
            int reg = ori.getRegisterA();
            String encoded = StrDec.encode(sr.getString());
            ImmutableStringReference encRef = new ImmutableStringReference(encoded);

            BuilderInstruction newConst = orig.getOpcode() == Opcode.CONST_STRING_JUMBO
                    ? new BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, reg, encRef)
                    : new BuilderInstruction21c(Opcode.CONST_STRING, reg, encRef);
            BuilderInstruction invoke = new BuilderInstruction35c(
                    Opcode.INVOKE_STATIC, 1, reg, 0, 0, 0, 0, DECODE_METHOD);
            BuilderInstruction moveRes = new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, reg);

            mut.replaceInstruction(pos, newConst);
            mut.addInstruction(pos + 1, invoke);
            mut.addInstruction(pos + 2, moveRes);
            countOut[0]++;
        }

        return new ImmutableMethod(
                m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
    }

    private static File buildDecoderDex(File ownApk, File workDir) throws IOException {
        List<ClassDef> classes = new ArrayList<>();
        MultiDexContainer<? extends DexBackedDexFile> container =
                DexFileFactory.loadDexContainer(ownApk, null);
        Opcodes detectedOpcodes = null;
        for (String entryName : container.getDexEntryNames()) {
            MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
            if (entry == null) continue;
            for (ClassDef cd : entry.getDexFile().getClasses()) {
                if (cd.getType().startsWith(DECODER_PREFIX)) {
                    classes.add(cd);
                    if (detectedOpcodes == null) {
                        detectedOpcodes = entry.getDexFile().getOpcodes();
                    }
                }
            }
        }
        boolean found = false;
        for (ClassDef cd : classes) {
            if (DECODER_DESCRIPTOR.equals(cd.getType())) {
                found = true;
                break;
            }
        }
        if (!found) {
            throw new IOException("mpmanager.str.StrDec is missing from AP Manager dex");
        }
        DexPool pool = new DexPool(detectedOpcodes != null ? detectedOpcodes : Opcodes.getDefault());
        for (ClassDef cd : classes) pool.internClass(cd);
        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        File out = new File(workDir, "strdec.dex");
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return out;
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
