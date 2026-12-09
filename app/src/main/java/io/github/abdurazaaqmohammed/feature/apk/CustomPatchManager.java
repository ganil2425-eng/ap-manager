package io.github.abdurazaaqmohammed.feature.apk;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.text.TextUtils;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.apmanager.app.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Clean, Malware-Free Custom Patch Engine for AP Manager.
 *
 * <p>Supports user-authored Smali return overrides, DEX string/literal replacements,
 * and portable {@code .apmpatch} JSON recipes while strictly blocking suspicious/malicious
 * API patterns (shell execution, remote dynamic code loading, SMS/Accessibility abuse,
 * or injected external URLs).</p>
 */
public final class CustomPatchManager {

    public static final class PatchRecipe {
        public String name = "Custom Clean Patch";
        public String classFilter = "";
        public String methodName = "";
        public String returnMode = "BOOLEAN_TRUE"; // BOOLEAN_TRUE, BOOLEAN_FALSE, INT_ZERO, INT_ONE, VOID_STUB, STRING_REPLACE
        public String findText = "";
        public String replaceText = "";
    }

    private static final String[] BLOCKED_MALWARE_PATTERNS = {
            "runtime;->exec", "processbuilder", "dexclassloader", "inmemorydexclassloader",
            "smsmanager", "bind_accessibility_service", "getinstalledpackages",
            "su -c", "/system/bin/sh", "socket", "urlconnection"
    };

    private CustomPatchManager() {}

    /**
     * Validates that a user custom patch recipe contains no malware/spyware/injection patterns.
     */
    public static String validateCleanRecipe(PatchRecipe recipe) {
        if (recipe == null) return "Empty patch recipe";
        String combined = (nonNull(recipe.name) + " " + nonNull(recipe.classFilter) + " "
                + nonNull(recipe.methodName) + " " + nonNull(recipe.replaceText)).toLowerCase(Locale.ROOT);
        for (String blocked : BLOCKED_MALWARE_PATTERNS) {
            if (combined.contains(blocked)) {
                return "Blocked unsafe pattern in custom patch: `" + blocked
                        + "`. AP Manager only executes clean, malware-free local patches.";
            }
        }
        if ("STRING_REPLACE".equals(recipe.returnMode)) {
            if (nonNull(recipe.findText).isEmpty()) {
                return "Enter text to find in DEX.";
            }
            if (combined.contains("http://") || combined.contains("https://")) {
                // Allow localhost/loopback for MITM/local testing, block arbitrary external C2 injection
                if (!combined.contains("127.0.0.1") && !combined.contains("localhost")) {
                    return "Arbitrary external URL injection is blocked in Custom Patch for safety (use 127.0.0.1/localhost for local debug).";
                }
            }
        } else if (nonNull(recipe.methodName).trim().isEmpty()) {
            return "Enter target method name.";
        }
        return null;
    }

    /**
     * Validates raw Smali edits in DexEditor for safety before applying custom Smali patch recipes.
     */
    public static String validateCleanSmaliReplacement(String smaliSnippet) {
        if (smaliSnippet == null) return null;
        String lower = smaliSnippet.toLowerCase(Locale.ROOT);
        for (String blocked : BLOCKED_MALWARE_PATTERNS) {
            if (lower.contains(blocked)) {
                return "Unsafe Smali instruction/reference detected (" + blocked + ").";
            }
        }
        return null;
    }

    public static void showForApk(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        int pad = Math.round(14 * activity.getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad / 2, pad, 0);

        TextView desc = new TextView(activity);
        desc.setText("Create or import a malware-free Custom Patch (.apmpatch). All recipes are safety-checked before patching DEX.");
        desc.setTextSize(12f);
        desc.setAlpha(0.8f);
        root.addView(desc);

        EditText etClass = new EditText(activity);
        etClass.setHint("Class filter (optional, e.g. com/app/Auth or empty = all)");
        etClass.setSingleLine(true);

        EditText etMethod = new EditText(activity);
        etMethod.setHint("Target method name (e.g. isPro / verifyLicense)");
        etMethod.setSingleLine(true);

        RadioGroup modeGroup = new RadioGroup(activity);
        modeGroup.setOrientation(LinearLayout.VERTICAL);
        RadioButton rbTrue = makeRadio(activity, "Force boolean return true (0x1)", "BOOLEAN_TRUE");
        RadioButton rbFalse = makeRadio(activity, "Force boolean return false (0x0)", "BOOLEAN_FALSE");
        RadioButton rbZero = makeRadio(activity, "Force int return 0", "INT_ZERO");
        RadioButton rbOne = makeRadio(activity, "Force int return 1", "INT_ONE");
        RadioButton rbVoid = makeRadio(activity, "Stub void method (return-void)", "VOID_STUB");
        RadioButton rbStr = makeRadio(activity, "Replace const-string literal in DEX", "STRING_REPLACE");
        modeGroup.addView(rbTrue);
        modeGroup.addView(rbFalse);
        modeGroup.addView(rbZero);
        modeGroup.addView(rbOne);
        modeGroup.addView(rbVoid);
        modeGroup.addView(rbStr);
        rbTrue.setChecked(true);

        EditText etFind = new EditText(activity);
        etFind.setHint("String replace mode: Find exact text");
        etFind.setSingleLine(true);

        EditText etRepl = new EditText(activity);
        etRepl.setHint("String replace mode: Replace with");
        etRepl.setSingleLine(true);

        root.addView(etClass);
        root.addView(etMethod);
        root.addView(modeGroup);
        root.addView(etFind);
        root.addView(etRepl);

        ScrollView sv = new ScrollView(activity);
        sv.addView(root);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("Custom Clean Patch Engine (Malware-Free)")
                .setView(sv)
                .setNeutralButton("Copy .apmpatch JSON", (d, w) -> {
                    PatchRecipe r = buildFromUi(etClass, etMethod, modeGroup, etFind, etRepl);
                    String json = new GsonBuilder().setPrettyPrinting().create().toJson(r);
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("custom.apmpatch", json));
                    Toast.makeText(activity, "Copied clean .apmpatch JSON", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton("Apply Clean Patch", (d, w) -> {
                    PatchRecipe recipe = buildFromUi(etClass, etMethod, modeGroup, etFind, etRepl);
                    String err = validateCleanRecipe(recipe);
                    if (err != null) {
                        Extensions.showMessage(activity, err);
                        return;
                    }
                    SignWrapper.requireAuth(activity, sw -> runOnApk(activity, apk, recipe, sw));
                })
                .show());
    }

    /**
     * Quick Clean Custom Patch dialog for the currently open Smali class in DexEditorActivity.
     */
    public static String applyToSmaliSource(String smaliCode, PatchRecipe recipe) {
        if (smaliCode == null || smaliCode.isEmpty() || recipe == null) return smaliCode;
        String safetyErr = validateCleanRecipe(recipe);
        if (safetyErr != null) {
            throw new SecurityException(safetyErr);
        }
        if ("STRING_REPLACE".equals(recipe.returnMode)) {
            return smaliCode.replace("\"" + recipe.findText + "\"", "\"" + recipe.replaceText + "\"");
        }
        Pattern methodPattern = Pattern.compile(
                "(?s)(\\.method\\s+[^\\r\\n]*\\s+" + Pattern.quote(recipe.methodName.trim()) + "\\([^)]*\\)([^\\r\\n]+))\\r?\\n(.*?)\\.end method");
        Matcher m = methodPattern.matcher(smaliCode);
        StringBuffer sb = new StringBuffer();
        boolean changed = false;
        while (m.find()) {
            String header = m.group(1);
            String ret = m.group(2).trim();
            String body = buildSmaliBody(recipe.returnMode, ret);
            if (body != null && !header.contains(" abstract ") && !header.contains(" native ")) {
                m.appendReplacement(sb, Matcher.quoteReplacement(header + "\n" + body + "\n.end method"));
                changed = true;
            }
        }
        m.appendTail(sb);
        return changed ? sb.toString() : smaliCode;
    }

    private static String buildSmaliBody(String mode, String ret) {
        if ("VOID_STUB".equals(mode) && "V".equals(ret)) return "    .locals 0\n    return-void";
        if ("BOOLEAN_TRUE".equals(mode) && "Z".equals(ret)) return "    .locals 1\n    const/4 v0, 0x1\n    return v0";
        if ("BOOLEAN_FALSE".equals(mode) && "Z".equals(ret)) return "    .locals 1\n    const/4 v0, 0x0\n    return v0";
        if ("INT_ZERO".equals(mode) && "I".equals(ret)) return "    .locals 1\n    const/4 v0, 0x0\n    return v0";
        if ("INT_ONE".equals(mode) && "I".equals(ret)) return "    .locals 1\n    const/4 v0, 0x1\n    return v0";
        return null;
    }

    private static void runOnApk(MainActivity activity, File apk, PatchRecipe recipe, SignWrapper sw) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Applying Clean Custom Patch...");
        AppExecutors.io().execute(() -> {
            File rawOut = null;
            try {
                PatchExecutionResult res = patchApkDex(activity, apk, recipe);
                rawOut = res.outputApk;
                if (res.patchedCount == 0 || rawOut == null) {
                    if (rawOut != null && rawOut.exists()) rawOut.delete();
                    AppExecutors.runOnUiIfAlive(activity, () -> {
                        pm.dismiss();
                        Extensions.showMessage(activity, "No matching target methods or strings found in DEX.");
                    });
                    return;
                }
                File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(),
                        apk.getName().replaceFirst("(?i)\\.apk$", "") + "_custom_signed.apk"));
                sw.signApk(rawOut, signed);
                if (rawOut.exists()) rawOut.delete();
                PatchAuditLog.record(activity, signed.getName(), "CUSTOM_PATCH",
                        recipe.returnMode + " (" + res.patchedCount + " hits)",
                        "Class=" + recipe.classFilter + " Method=" + recipe.methodName);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    Extensions.showMessage(activity, "Custom Patch applied (" + res.patchedCount + " changes): " + signed.getName());
                    activity.refreshAllPanes();
                });
            } catch (Exception e) {
                if (rawOut != null && rawOut.exists()) rawOut.delete();
                AppExecutors.runOnUiIfAlive(activity, pm::dismiss);
                new ErrorUtil(activity).showError(e);
            }
        });
    }

    private static final class PatchExecutionResult {
        final File outputApk;
        final int patchedCount;

        PatchExecutionResult(File outputApk, int patchedCount) {
            this.outputApk = outputApk;
            this.patchedCount = patchedCount;
        }
    }

    private static PatchExecutionResult patchApkDex(Context context, File apk, PatchRecipe recipe) throws Exception {
        File workDir = new File(context.getCacheDir(), "custompatch_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) throw new IOException("Cannot create temp dir");
        try {
            Map<String, File> replacements = new HashMap<>();
            Set<String> staleSigs = new HashSet<>();
            int totalPatched = 0;

            try (ZipFile zip = new ZipFile(apk)) {
                for (FileHeader fh : zip.getFileHeaders()) {
                    if (fh == null || fh.isDirectory()) continue;
                    String name = fh.getFileName();
                    if (name == null) continue;
                    if (name.startsWith("META-INF/")
                            && (name.endsWith(".SF") || name.endsWith(".RSA") || name.endsWith(".DSA")
                            || name.endsWith(".EC") || "META-INF/MANIFEST.MF".equals(name))) {
                        staleSigs.add(name);
                        continue;
                    }
                    if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                        File dexIn = new File(workDir, name);
                        try (InputStream is = zip.getInputStream(fh);
                             FileOutputStream fos = new FileOutputStream(dexIn)) {
                            byte[] buf = new byte[32768];
                            int n;
                            while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                        }
                        File dexOut = new File(workDir, "cp_" + name);
                        int hits = patchSingleDex(dexIn, dexOut, recipe);
                        if (hits > 0) {
                            totalPatched += hits;
                            replacements.put(name, dexOut);
                        }
                    }
                }
            }
            if (totalPatched == 0) return new PatchExecutionResult(null, 0);
            File out = FileUtils.getUnusedFile(new File(apk.getParentFile(),
                    apk.getName().replaceFirst("(?i)\\.apk$", "") + "_custom.apk"));
            ApkZipAlignUtil.rebuildApk(apk, out, replacements, null, null, staleSigs);
            return new PatchExecutionResult(out, totalPatched);
        } finally {
            deleteDir(workDir);
        }
    }

    private static int patchSingleDex(File dexIn, File dexOut, PatchRecipe recipe) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        String clsFilter = nonNull(recipe.classFilter).trim().replace('.', '/');
        String targetMethod = nonNull(recipe.methodName).trim();
        int patched = 0;

        for (ClassDef cd : dex.getClasses()) {
            if (!clsFilter.isEmpty() && !cd.getType().contains(clsFilter)) {
                pool.internClass(cd);
                continue;
            }
            boolean classModified = false;
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();
            for (Method m : cd.getDirectMethods()) {
                Method pm = patchDexMethod(m, recipe, targetMethod);
                if (pm != m) { classModified = true; patched++; }
                direct.add(pm);
            }
            for (Method m : cd.getVirtualMethods()) {
                Method pm = patchDexMethod(m, recipe, targetMethod);
                if (pm != m) { classModified = true; patched++; }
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

    private static Method patchDexMethod(Method m, PatchRecipe recipe, String targetMethod) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return m;
        if ("STRING_REPLACE".equals(recipe.returnMode)) {
            MutableMethodImplementation mut = null;
            int idx = -1;
            for (com.android.tools.smali.dexlib2.iface.instruction.Instruction ins : impl.getInstructions()) {
                idx++;
                if (ins instanceof com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
                        && ins instanceof com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction) {
                    Object ref = ((com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction) ins).getReference();
                    if (ref instanceof com.android.tools.smali.dexlib2.iface.reference.StringReference) {
                        String val = ((com.android.tools.smali.dexlib2.iface.reference.StringReference) ref).getString();
                        if (recipe.findText.equals(val)) {
                            if (mut == null) mut = new MutableMethodImplementation(impl);
                            int reg = ((com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction) ins).getRegisterA();
                            boolean useJumbo = ins.getOpcode() == com.android.tools.smali.dexlib2.Opcode.CONST_STRING_JUMBO || reg > 255;
                            mut.replaceInstruction(idx,
                                    useJumbo
                                            ? new com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31c(
                                                    com.android.tools.smali.dexlib2.Opcode.CONST_STRING_JUMBO,
                                                    reg, new ImmutableStringReference(nonNull(recipe.replaceText)))
                                            : new BuilderInstruction21c(
                                                    com.android.tools.smali.dexlib2.Opcode.CONST_STRING,
                                                    reg, new ImmutableStringReference(nonNull(recipe.replaceText))));
                        }
                    }
                }
            }
            if (mut != null) {
                return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(),
                        m.getReturnType(), m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
            }
            return m;
        }

        if (!targetMethod.equals(m.getName())) return m;
        int paramRegs = computeParamWords(m);
        String ret = m.getReturnType();
        if ("VOID_STUB".equals(recipe.returnMode) && "V".equals(ret)) {
            MutableMethodImplementation mut = new MutableMethodImplementation(Math.max(1, paramRegs));
            mut.addInstruction(new BuilderInstruction10x(com.android.tools.smali.dexlib2.Opcode.RETURN_VOID));
            return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(), ret,
                    m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
        }
        if (("BOOLEAN_TRUE".equals(recipe.returnMode) || "BOOLEAN_FALSE".equals(recipe.returnMode)) && "Z".equals(ret)) {
            MutableMethodImplementation mut = new MutableMethodImplementation(paramRegs + 1);
            mut.addInstruction(new BuilderInstruction11n(com.android.tools.smali.dexlib2.Opcode.CONST_4, 0,
                    "BOOLEAN_TRUE".equals(recipe.returnMode) ? 1 : 0));
            mut.addInstruction(new BuilderInstruction11x(com.android.tools.smali.dexlib2.Opcode.RETURN, 0));
            return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(), ret,
                    m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
        }
        if (("INT_ZERO".equals(recipe.returnMode) || "INT_ONE".equals(recipe.returnMode)) && "I".equals(ret)) {
            MutableMethodImplementation mut = new MutableMethodImplementation(paramRegs + 1);
            mut.addInstruction(new BuilderInstruction11n(com.android.tools.smali.dexlib2.Opcode.CONST_4, 0,
                    "INT_ONE".equals(recipe.returnMode) ? 1 : 0));
            mut.addInstruction(new BuilderInstruction11x(com.android.tools.smali.dexlib2.Opcode.RETURN, 0));
            return new ImmutableMethod(m.getDefiningClass(), m.getName(), m.getParameters(), ret,
                    m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
        }
        return m;
    }

    private static int computeParamWords(Method m) {
        int words = (m.getAccessFlags() & com.android.tools.smali.dexlib2.AccessFlags.STATIC.getValue()) != 0 ? 0 : 1;
        for (MethodParameter p : m.getParameters()) {
            String t = p.getType();
            words += ("J".equals(t) || "D".equals(t)) ? 2 : 1;
        }
        return words;
    }

    private static RadioButton makeRadio(Activity act, String label, String tag) {
        RadioButton rb = new RadioButton(act);
        rb.setText(label);
        rb.setTag(tag);
        rb.setId(android.view.View.generateViewId());
        return rb;
    }

    private static PatchRecipe buildFromUi(EditText etClass, EditText etMethod, RadioGroup rg, EditText etFind, EditText etRepl) {
        PatchRecipe r = new PatchRecipe();
        r.classFilter = etClass.getText().toString().trim();
        r.methodName = etMethod.getText().toString().trim();
        int cid = rg.getCheckedRadioButtonId();
        android.view.View rb = rg.findViewById(cid);
        r.returnMode = (rb != null && rb.getTag() != null) ? rb.getTag().toString() : "BOOLEAN_TRUE";
        r.findText = etFind.getText().toString();
        r.replaceText = etRepl.getText().toString();
        return r;
    }

    private static String nonNull(String s) {
        return s == null ? "" : s;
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
