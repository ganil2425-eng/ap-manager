package io.github.ap_manager.feature.apk;

import android.content.Context;
import android.graphics.Typeface;
import android.text.InputType;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.apmanager.app.R;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;
import com.reandroid.arsc.value.ValueType;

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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.github.ap_manager.ui.common.util.DialogUtil;
import io.github.ap_manager.ui.common.util.UiButtons;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.io.FileUtils;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.misc.ErrorUtil;
import io.github.ap_manager.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * APK Permission Control & Zero-Crash Virtual Location Privacy Guard.
 *
 * <p>Lets users strip unwanted permissions (such as GPS Location, Camera, Microphone,
 * Phone State, Contacts, or Ad ID) from any APK AND optionally injects {@code mpmanager.privguard}
 * runtime/DEX hooks so apps never crash with {@link SecurityException} or lock the user out
 * when real permissions remain disabled.</p>
 */
public final class ApkPermissionPrivacyGuard {

    private static final String HOOK_CLASS_DESC = "Lmpmanager/privguard/PrivGuardHook;";
    private static final String PROVIDER_CLASS = "mpmanager.privguard.PrivGuardProvider";
    private static final String PACKAGE_PREFIX = "Lmpmanager/privguard/";

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_VALUE = 0x01010024;
    private static final int ATTR_EXPORTED = 0x01010010;
    private static final int ATTR_MULTIPROCESS = 0x01010013;
    private static final int ATTR_AUTHORITIES = 0x01010018;
    private static final int ATTR_INIT_ORDER = 0x01010366;

    public static final class PermEntry {
        public final String permission;
        public final String category;
        public boolean keep = true;

        PermEntry(String permission, String category) {
            this.permission = permission;
            this.category = category;
        }
    }

    public static final class Options {
        public final Set<String> removePermissions = new HashSet<>();
        public boolean injectZeroCrashHook = true;
        public boolean fakeGrantToApp = true;
        public double mockLatitude = 0.0d;
        public double mockLongitude = 0.0d;
    }

    private ApkPermissionPrivacyGuard() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText(activity.getString(R.string.loading));

        AppExecutors.io().execute(() -> {
            try {
                List<PermEntry> perms = loadPermissions(apk);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    if (perms.isEmpty()) {
                        Extensions.showMessage(activity, "No <uses-permission> declarations found in this APK.");
                        return;
                    }
                    showDialog(activity, dialogUtil, apk, perms);
                });
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
            }
        });
    }

    public static List<PermEntry> loadPermissions(File apk) throws Exception {
        Map<String, PermEntry> map = new LinkedHashMap<>();
        try (ZipFile zip = new ZipFile(apk)) {
            FileHeader fh = zip.getFileHeader("AndroidManifest.xml");
            if (fh == null) return new ArrayList<>();
            AndroidManifestBlock manifest;
            try (InputStream is = zip.getInputStream(fh)) {
                manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAllBytes(is)));
            }
            ResXmlElement rootEl = manifest.getManifestElement();
            if (rootEl == null) return new ArrayList<>();
            for (Iterator<ResXmlElement> it = rootEl.getElements(); it.hasNext(); ) {
                ResXmlElement child = it.next();
                String tag = child.getName();
                if (!"uses-permission".equals(tag) && !"uses-permission-sdk-23".equals(tag)) continue;
                ResXmlAttribute nameAttr = child.searchAttributeByResourceId(ATTR_NAME);
                String perm = nameAttr != null ? nameAttr.getValueAsString() : null;
                if (perm != null && !perm.isEmpty() && !map.containsKey(perm)) {
                    map.put(perm, new PermEntry(perm, classifyPermission(perm)));
                }
            }
        }
        return new ArrayList<>(map.values());
    }

    private static String classifyPermission(String perm) {
        String up = perm.toUpperCase(Locale.ROOT);
        if (up.contains("LOCATION")) return "Location";
        if (up.contains("CAMERA") || up.contains("RECORD_AUDIO")) return "Camera / Mic";
        if (up.contains("READ_PHONE") || up.contains("CALL_LOG") || up.contains("PHONE_NUMBERS")) return "Phone / ID";
        if (up.contains("CONTACTS") || up.contains("SMS") || up.contains("CALENDAR")) return "Personal Data";
        if (up.contains("AD_ID") || up.contains("QUERY_ALL_PACKAGES") || up.contains("ACTIVITY_RECOGNITION")) return "Tracking";
        if (up.contains("STORAGE") || up.contains("MEDIA_")) return "Storage / Media";
        return "System";
    }

    private static void showDialog(MainActivity activity, DialogUtil dialogUtil, File apk, List<PermEntry> perms) {
        int pad = Math.round(14 * activity.getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad / 2, pad, 0);

        TextView hint = new TextView(activity);
        hint.setText("Uncheck permissions to REMOVE from APK. Zero-Crash Guard lets Location/Privacy stay OFF while keeping the app working without errors.");
        hint.setTextSize(12f);
        hint.setAlpha(0.8f);
        root.addView(hint);

        LinearLayout presetRow = new LinearLayout(activity);
        presetRow.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnBlockLoc = UiButtons.create(activity, R.string.apply, UiButtons.Variant.TONAL);
        btnBlockLoc.setText("Block All Location + Trackers");
        presetRow.addView(btnBlockLoc);
        root.addView(presetRow);

        List<CheckBox> boxes = new ArrayList<>(perms.size());
        LinearLayout listLayout = new LinearLayout(activity);
        listLayout.setOrientation(LinearLayout.VERTICAL);
        for (PermEntry e : perms) {
            CheckBox cb = new CheckBox(activity);
            String shortName = e.permission.replace("android.permission.", "");
            cb.setText("[" + e.category + "] " + shortName);
            cb.setTextSize(12.5f);
            cb.setChecked(e.keep);
            cb.setOnCheckedChangeListener((b, checked) -> e.keep = checked);
            boxes.add(cb);
            listLayout.addView(cb);
        }

        btnBlockLoc.setOnClickListener(v -> {
            int blocked = 0;
            for (int i = 0; i < perms.size(); i++) {
                PermEntry pe = perms.get(i);
                String cat = pe.category;
                if ("Location".equals(cat) || "Tracking".equals(cat)) {
                    pe.keep = false;
                    boxes.get(i).setChecked(false);
                    blocked++;
                }
            }
            Extensions.showMessage(activity, blocked > 0
                    ? "Selected " + blocked + " Location/Tracking permission(s) for removal."
                    : "No Location/Tracking permissions declared in this APK.");
        });

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(listLayout);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(230 * activity.getResources().getDisplayMetrics().density)));

        MaterialSwitch swZeroCrash = new MaterialSwitch(activity);
        swZeroCrash.setText("Zero-Crash Hook (bypass SecurityException & Permission check)");
        swZeroCrash.setChecked(true);
        root.addView(swZeroCrash);

        LinearLayout coordRow = new LinearLayout(activity);
        coordRow.setOrientation(LinearLayout.HORIZONTAL);
        EditText etLat = new EditText(activity);
        etLat.setHint("Virtual Lat (0.0)");
        etLat.setText("0.0");
        etLat.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL | InputType.TYPE_NUMBER_FLAG_SIGNED);
        EditText etLon = new EditText(activity);
        etLon.setHint("Virtual Lon (0.0)");
        etLon.setText("0.0");
        etLon.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL | InputType.TYPE_NUMBER_FLAG_SIGNED);
        LinearLayout.LayoutParams half = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        coordRow.addView(etLat, half);
        coordRow.addView(etLon, half);
        root.addView(coordRow);

        ScrollView outer = new ScrollView(activity);
        outer.addView(root);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("Permission & Virtual Location Guard")
                .setView(outer)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.apply, (d, w) -> {
                    Options opts = new Options();
                    for (PermEntry pe : perms) {
                        if (!pe.keep) opts.removePermissions.add(pe.permission);
                    }
                    if (opts.removePermissions.isEmpty()) {
                        Extensions.showMessage(activity, "No permissions were unchecked.");
                        return;
                    }
                    opts.injectZeroCrashHook = swZeroCrash.isChecked();
                    opts.fakeGrantToApp = swZeroCrash.isChecked();
                    opts.mockLatitude = parseDouble(etLat.getText().toString(), 0.0d);
                    opts.mockLongitude = parseDouble(etLon.getText().toString(), 0.0d);

                    SignWrapper.requireAuth(activity, sw -> {
                        ProgressManager pm = new ProgressManager(activity, true).show();
                        pm.setText("Applying Permission & Privacy Guard...");
                        AppExecutors.io().execute(() -> {
                            File rawOut = null;
                            try {
                                rawOut = applyPrivacyGuard(activity, apk, opts);
                                File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(),
                                        apk.getName().replaceFirst("(?i)\\.apk$", "") + "_privguard_signed.apk"));
                                sw.signApk(rawOut, signed);
                                if (rawOut.exists()) rawOut.delete();
                                PatchAuditLog.record(activity, signed.getName(), "PRIVACY_GUARD",
                                        "Removed " + opts.removePermissions.size() + " permissions (Zero-Crash=" + opts.injectZeroCrashHook + ")",
                                        String.join(", ", opts.removePermissions));
                                AppExecutors.runOnUiIfAlive(activity, () -> {
                                    pm.dismiss();
                                    Extensions.showMessage(activity, "Saved: " + signed.getName());
                                    activity.refreshAllPanes();
                                });
                            } catch (Exception e) {
                                if (rawOut != null && rawOut.exists()) rawOut.delete();
                                AppExecutors.runOnUiIfAlive(activity, pm::dismiss);
                                new ErrorUtil(activity).showError(e);
                            }
                        });
                    });
                })
                .show());
    }

    public static File applyPrivacyGuard(Context context, File inputApk, Options opts) throws Exception {
        if (context == null || inputApk == null || !inputApk.isFile() || opts == null || opts.removePermissions.isEmpty()) {
            throw new IOException("Invalid APK or empty permission selection");
        }
        File workDir = new File(context.getCacheDir(), "privguard_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }
        try {
            Map<String, File> replacements = new HashMap<>();
            Map<String, File> additions = new HashMap<>();
            Set<String> staleSigs = new HashSet<>();

            boolean blockLoc = false;
            for (String p : opts.removePermissions) {
                if (p.toUpperCase(Locale.ROOT).contains("LOCATION")) {
                    blockLoc = true;
                    break;
                }
            }

            try (ZipFile zip = new ZipFile(inputApk)) {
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
                    if (opts.injectZeroCrashHook && name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                        File dexIn = new File(workDir, name);
                        try (InputStream is = zip.getInputStream(fh);
                             FileOutputStream fos = new FileOutputStream(dexIn)) {
                            byte[] buf = new byte[32768];
                            int n;
                            while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                        }
                        File dexOut = new File(workDir, "pg_" + name);
                        if (patchDexLocationAndPermissions(dexIn, dexOut, blockLoc) > 0) {
                            replacements.put(name, dexOut);
                        }
                    }
                }

                File patchedManifest = patchManifest(zip, opts, new File(workDir, "AndroidManifest.xml"));
                replacements.put("AndroidManifest.xml", patchedManifest);
            }

            if (opts.injectZeroCrashHook) {
                String selfApk = context.getApplicationInfo().sourceDir;
                if (selfApk != null) {
                    File hookDex = buildHookDex(new File(selfApk), workDir);
                    additions.put(DocumentsProviderInjector.nextDexName(inputApk), hookDex);
                }
            }

            File outApk = FileUtils.getUnusedFile(new File(inputApk.getParentFile(),
                    inputApk.getName().replaceFirst("(?i)\\.apk$", "") + "_privguard.apk"));
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, additions, staleSigs);
            return outApk;
        } finally {
            deleteDir(workDir);
        }
    }

    private static int patchDexLocationAndPermissions(File dexIn, File dexOut, boolean blockLoc) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        int patchedMethods = 0;

        for (ClassDef cd : dex.getClasses()) {
            boolean classModified = false;
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();
            for (Method m : cd.getDirectMethods()) {
                Method pm = rewriteMethodCalls(m, blockLoc);
                if (pm != m) {
                    classModified = true;
                    patchedMethods++;
                }
                direct.add(pm);
            }
            for (Method m : cd.getVirtualMethods()) {
                Method pm = rewriteMethodCalls(m, blockLoc);
                if (pm != m) {
                    classModified = true;
                    patchedMethods++;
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
        if (patchedMethods == 0) return 0;
        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        try (FileOutputStream fos = new FileOutputStream(dexOut)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return patchedMethods;
    }

    private static Method rewriteMethodCalls(Method m, boolean blockLoc) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return m;
        List<int[]> hitIndices = new ArrayList<>();
        List<MethodReference> hitOrig = new ArrayList<>();
        List<MethodReference> hitRepl = new ArrayList<>();
        int scanIdx = -1;
        for (Instruction ins : impl.getInstructions()) {
            scanIdx++;
            com.android.tools.smali.dexlib2.Opcode op = ins.getOpcode();
            if (op != com.android.tools.smali.dexlib2.Opcode.INVOKE_VIRTUAL
                    && op != com.android.tools.smali.dexlib2.Opcode.INVOKE_VIRTUAL_RANGE
                    && op != com.android.tools.smali.dexlib2.Opcode.INVOKE_STATIC
                    && op != com.android.tools.smali.dexlib2.Opcode.INVOKE_STATIC_RANGE
                    && op != com.android.tools.smali.dexlib2.Opcode.INVOKE_INTERFACE
                    && op != com.android.tools.smali.dexlib2.Opcode.INVOKE_INTERFACE_RANGE) {
                continue;
            }
            if (!(ins instanceof ReferenceInstruction)) continue;
            Object ref = ((ReferenceInstruction) ins).getReference();
            if (!(ref instanceof MethodReference)) continue;
            MethodReference mr = (MethodReference) ref;
            MethodReference replacementRef = mapTargetMethod(mr, blockLoc);
            if (replacementRef == null) continue;
            hitIndices.add(new int[]{scanIdx});
            hitOrig.add(mr);
            hitRepl.add(replacementRef);
        }
        if (hitIndices.isEmpty()) return m;

        MutableMethodImplementation mut = new MutableMethodImplementation(impl);
        boolean modified = false;
        for (int i = hitIndices.size() - 1; i >= 0; i--) {
            int pos = hitIndices.get(i)[0];
            MethodReference origRef = hitOrig.get(i);
            MethodReference replacementRef = hitRepl.get(i);
            BuilderInstruction cur = mut.getInstructions().get(pos);

            BuilderInstruction newIns = null;
            if (cur instanceof FiveRegisterInstruction) {
                FiveRegisterInstruction f = (FiveRegisterInstruction) cur;
                newIns = new BuilderInstruction35c(
                        com.android.tools.smali.dexlib2.Opcode.INVOKE_STATIC,
                        f.getRegisterCount(),
                        f.getRegisterC(), f.getRegisterD(), f.getRegisterE(), f.getRegisterF(), f.getRegisterG(),
                        replacementRef);
            } else if (cur instanceof RegisterRangeInstruction) {
                RegisterRangeInstruction rr = (RegisterRangeInstruction) cur;
                newIns = new BuilderInstruction3rc(
                        com.android.tools.smali.dexlib2.Opcode.INVOKE_STATIC_RANGE,
                        rr.getStartRegister(), rr.getRegisterCount(), replacementRef);
            }
            if (newIns != null) {
                mut.replaceInstruction(pos, newIns);
                modified = true;
                // Keep ART verifier type intact when Object return bridges to specific type (e.g. Task)
                if ("Ljava/lang/Object;".equals(replacementRef.getReturnType())
                        && !"Ljava/lang/Object;".equals(origRef.getReturnType())
                        && pos + 1 < mut.getInstructions().size()) {
                    BuilderInstruction nextIns = mut.getInstructions().get(pos + 1);
                    if (nextIns.getOpcode() == com.android.tools.smali.dexlib2.Opcode.MOVE_RESULT_OBJECT
                            && nextIns instanceof com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction) {
                        int dstReg = ((com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction) nextIns).getRegisterA();
                        mut.addInstruction(pos + 2, new com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c(
                                com.android.tools.smali.dexlib2.Opcode.CHECK_CAST,
                                dstReg,
                                new com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference(origRef.getReturnType())));
                    }
                }
            }
        }
        if (!modified) return m;
        return new ImmutableMethod(
                m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
    }

    private static MethodReference mapTargetMethod(MethodReference mr, boolean blockLoc) {
        String cls = mr.getDefiningClass();
        String name = mr.getName();
        String ret = mr.getReturnType();
        List<? extends CharSequence> params = mr.getParameterTypes();

        if ("checkSelfPermission".equals(name) && "I".equals(ret)) {
            if (("Landroid/content/Context;".equals(cls) || "Landroid/app/Activity;".equals(cls))
                    && params.size() == 1 && "Ljava/lang/String;".equals(params.get(0).toString())) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeCheckSelfPermission",
                        Arrays.asList("Landroid/content/Context;", "Ljava/lang/String;"), "I");
            }
            if (("Landroidx/core/content/ContextCompat;".equals(cls)
                    || "Landroid/support/v4/content/ContextCompat;".equals(cls)
                    || "Landroidx/core/content/PermissionChecker;".equals(cls))
                    && params.size() == 2
                    && "Landroid/content/Context;".equals(params.get(0).toString())
                    && "Ljava/lang/String;".equals(params.get(1).toString())) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeCheckSelfPermission",
                        Arrays.asList("Landroid/content/Context;", "Ljava/lang/String;"), "I");
            }
        }
        if ("enforcePermission".equals(name) && "V".equals(ret) && params.size() == 4
                && ("Landroid/content/Context;".equals(cls) || "Landroid/content/ContextWrapper;".equals(cls) || "Landroid/app/Activity;".equals(cls))) {
            return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeEnforcePermission",
                    Arrays.asList("Landroid/content/Context;", "Ljava/lang/String;", "I", "I", "Ljava/lang/String;"), "V");
        }
        if ("enforceCallingOrSelfPermission".equals(name) && "V".equals(ret) && params.size() == 2
                && ("Landroid/content/Context;".equals(cls) || "Landroid/content/ContextWrapper;".equals(cls) || "Landroid/app/Activity;".equals(cls))) {
            return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeEnforceCallingOrSelfPermission",
                    Arrays.asList("Landroid/content/Context;", "Ljava/lang/String;", "Ljava/lang/String;"), "V");
        }

        if (!blockLoc) return null;

        if ("Landroid/net/wifi/WifiManager;".equals(cls) && "getScanResults".equals(name)
                && params.isEmpty() && "Ljava/util/List;".equals(ret)) {
            return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeWifiScanResults",
                    Arrays.asList("Landroid/net/wifi/WifiManager;"), "Ljava/util/List;");
        }

        if ("Landroid/location/LocationManager;".equals(cls)) {
            if ("isProviderEnabled".equals(name) && "Z".equals(ret) && params.size() == 1) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeIsProviderEnabled",
                        Arrays.asList("Landroid/location/LocationManager;", "Ljava/lang/String;"), "Z");
            }
            if ("getLastKnownLocation".equals(name) && "Landroid/location/Location;".equals(ret) && params.size() == 1) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeGetLastKnownLocation",
                        Arrays.asList("Landroid/location/LocationManager;", "Ljava/lang/String;"), "Landroid/location/Location;");
            }
            if ("requestLocationUpdates".equals(name) && "V".equals(ret) && params.size() == 4
                    && "Ljava/lang/String;".equals(params.get(0).toString())
                    && "Landroid/location/LocationListener;".equals(params.get(3).toString())) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeRequestLocationUpdates",
                        Arrays.asList("Landroid/location/LocationManager;", "Ljava/lang/String;", "J", "F", "Landroid/location/LocationListener;"), "V");
            }
            if ("requestLocationUpdates".equals(name) && "V".equals(ret) && params.size() == 5
                    && "Ljava/lang/String;".equals(params.get(0).toString())
                    && "Landroid/location/LocationListener;".equals(params.get(3).toString())
                    && "Landroid/os/Looper;".equals(params.get(4).toString())) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeRequestLocationUpdates",
                        Arrays.asList("Landroid/location/LocationManager;", "Ljava/lang/String;", "J", "F", "Landroid/location/LocationListener;", "Landroid/os/Looper;"), "V");
            }
            if ("requestSingleUpdate".equals(name) && "V".equals(ret) && params.size() == 3
                    && "Ljava/lang/String;".equals(params.get(0).toString())
                    && "Landroid/location/LocationListener;".equals(params.get(1).toString())
                    && "Landroid/os/Looper;".equals(params.get(2).toString())) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeRequestSingleUpdate",
                        Arrays.asList("Landroid/location/LocationManager;", "Ljava/lang/String;", "Landroid/location/LocationListener;", "Landroid/os/Looper;"), "V");
            }
        }

        if ("Landroid/location/Location;".equals(cls) && params.isEmpty() && "D".equals(ret)) {
            if ("getLatitude".equals(name)) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeGetLatitude",
                        Arrays.asList("Landroid/location/Location;"), "D");
            }
            if ("getLongitude".equals(name)) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeGetLongitude",
                        Arrays.asList("Landroid/location/Location;"), "D");
            }
        }

        if ("Lcom/google/android/gms/location/FusedLocationProviderClient;".equals(cls)) {
            if ("getLastLocation".equals(name) && params.isEmpty() && "Lcom/google/android/gms/tasks/Task;".equals(ret)) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeFusedLastLocation",
                        Arrays.asList("Ljava/lang/Object;"), "Ljava/lang/Object;");
            }
            if ("requestLocationUpdates".equals(name) && params.size() == 3
                    && "Lcom/google/android/gms/tasks/Task;".equals(ret)
                    && "Lcom/google/android/gms/location/LocationCallback;".equals(params.get(1).toString())
                    && "Landroid/os/Looper;".equals(params.get(2).toString())) {
                return new ImmutableMethodReference(HOOK_CLASS_DESC, "safeFusedRequestLocationUpdates",
                        Arrays.asList("Ljava/lang/Object;", "Ljava/lang/Object;", "Ljava/lang/Object;", "Landroid/os/Looper;"), "Ljava/lang/Object;");
            }
        }
        return null;
    }

    private static File patchManifest(ZipFile zip, Options opts, File out) throws Exception {
        FileHeader fh = zip.getFileHeader("AndroidManifest.xml");
        if (fh == null) throw new IOException("APK has no AndroidManifest.xml");
        AndroidManifestBlock manifest;
        try (InputStream is = zip.getInputStream(fh)) {
            manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAllBytes(is)));
        }
        ResXmlElement root = manifest.getManifestElement();
        if (root != null) {
            List<ResXmlElement> toRemove = new ArrayList<>();
            for (Iterator<ResXmlElement> it = root.getElements(); it.hasNext(); ) {
                ResXmlElement child = it.next();
                String tag = child.getName();
                if (!"uses-permission".equals(tag) && !"uses-permission-sdk-23".equals(tag)) continue;
                ResXmlAttribute nameAttr = child.searchAttributeByResourceId(ATTR_NAME);
                if (nameAttr != null && opts.removePermissions.contains(nameAttr.getValueAsString())) {
                    toRemove.add(child);
                }
            }
            for (ResXmlElement rm : toRemove) root.remove(rm);
        }

        if (opts.injectZeroCrashHook) {
            String pkg = manifest.getPackageName();
            if (pkg != null && !pkg.isEmpty()) {
                String authority = pkg + ".mpmanager.privguard";
                ResXmlElement app = manifest.getOrCreateApplicationElement();
                ResXmlElement provider = null;
                for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                    ResXmlElement el = it.next();
                    if ("provider".equals(el.getName())) {
                        ResXmlAttribute authAttr = el.searchAttributeByResourceId(ATTR_AUTHORITIES);
                        if (authAttr != null && authority.equals(authAttr.getValueAsString())) {
                            provider = el;
                            break;
                        }
                    }
                }
                if (provider == null) {
                    provider = app.newElement("provider");
                    provider.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(PROVIDER_CLASS);
                    provider.getOrCreateAndroidAttribute("authorities", ATTR_AUTHORITIES).setValueAsString(authority);
                    provider.getOrCreateAndroidAttribute("exported", ATTR_EXPORTED).setValueAsBoolean(false);
                    provider.getOrCreateAndroidAttribute("multiprocess", ATTR_MULTIPROCESS).setValueAsBoolean(true);
                    provider.getOrCreateAndroidAttribute("initOrder", ATTR_INIT_ORDER).setTypeAndData(ValueType.DEC, Integer.MAX_VALUE - 1);
                }
                setMeta(provider, "mpmanager.privguard.blocked_perms", String.join(",", opts.removePermissions));
                setMetaBool(provider, "mpmanager.privguard.fake_grant", opts.fakeGrantToApp);
                setMeta(provider, "mpmanager.privguard.mock_lat", String.valueOf(opts.mockLatitude));
                setMeta(provider, "mpmanager.privguard.mock_lon", String.valueOf(opts.mockLongitude));
            }
        }

        manifest.refresh();
        manifest.writeBytes(out);
        return out;
    }

    private static void setMeta(ResXmlElement provider, String key, String value) {
        ResXmlElement meta = provider.newElement("meta-data");
        meta.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(key);
        meta.getOrCreateAndroidAttribute("value", ATTR_VALUE).setValueAsString(value);
    }

    private static void setMetaBool(ResXmlElement provider, String key, boolean value) {
        ResXmlElement meta = provider.newElement("meta-data");
        meta.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(key);
        meta.getOrCreateAndroidAttribute("value", ATTR_VALUE).setValueAsBoolean(value);
    }

    private static File buildHookDex(File ownApk, File workDir) throws IOException {
        List<ClassDef> classes = new ArrayList<>();
        MultiDexContainer<? extends DexBackedDexFile> container =
                DexFileFactory.loadDexContainer(ownApk, null);
        Opcodes detectedOpcodes = null;
        for (String entryName : container.getDexEntryNames()) {
            MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
            if (entry == null) continue;
            for (ClassDef cd : entry.getDexFile().getClasses()) {
                if (cd.getType().startsWith(PACKAGE_PREFIX)) {
                    classes.add(cd);
                    if (detectedOpcodes == null) {
                        detectedOpcodes = entry.getDexFile().getOpcodes();
                    }
                }
            }
        }
        DexPool pool = new DexPool(detectedOpcodes != null ? detectedOpcodes : Opcodes.getDefault());
        for (ClassDef cd : classes) pool.internClass(cd);
        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        File out = new File(workDir, "privguard.dex");
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return out;
    }

    private static byte[] readAllBytes(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static double parseDouble(String s, double def) {
        try {
            return (s == null || s.trim().isEmpty()) ? def : Double.parseDouble(s.trim());
        } catch (NumberFormatException ignored) {
            return def;
        }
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
