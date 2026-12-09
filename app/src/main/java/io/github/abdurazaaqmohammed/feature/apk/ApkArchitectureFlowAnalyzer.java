package io.github.abdurazaaqmohammed.feature.apk;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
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
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * APK Architecture & Control-Flow Explorer.
 *
 * <p>Traces entry points, Activities/Services/Receivers/Providers, JNI native library
 * loaders (.so -> Java/Kotlin controllers), and key File IO / Network / Database /
 * UI controllers inside an APK so developers and reverse engineers can see how
 * execution flows and which classes control each subsystem.</p>
 */
public final class ApkArchitectureFlowAnalyzer {

    private static final int ATTR_NAME = 0x01010003;

    public static final class FlowReport {
        public String packageName = "";
        public String applicationClass = "(default android.app.Application)";
        public String launcherActivity = "(not found)";
        public final List<String> activities = new ArrayList<>();
        public final List<String> services = new ArrayList<>();
        public final List<String> receivers = new ArrayList<>();
        public final List<String> providers = new ArrayList<>();
        public final Set<String> nativeLibs = new LinkedHashSet<>();
        public final Map<String, Set<String>> jniLoaders = new LinkedHashMap<>();
        public final Set<String> nativeMethodClasses = new LinkedHashSet<>();
        public final Set<String> networkControllers = new LinkedHashSet<>();
        public final Set<String> ioStorageControllers = new LinkedHashSet<>();
        public final Set<String> databasePrefControllers = new LinkedHashSet<>();
        public final Set<String> uiLayoutControllers = new LinkedHashSet<>();
        public final Set<String> flagAndConfigKeys = new LinkedHashSet<>();
        public final Set<String> permissionCryptoControllers = new LinkedHashSet<>();
        public int dexCount;
        public int totalClasses;
        public int scannedClasses;
        public long elapsedMs;
    }

    private ApkArchitectureFlowAnalyzer() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Mapping APK flow & controllers...");
        AppExecutors.io().execute(() -> {
            try {
                FlowReport report = analyze(apk);
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> showReportDialog(activity, dialogUtil, apk, report));
            } catch (Exception e) {
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> new ErrorUtil(activity).showError(e));
            }
        });
    }

    public static FlowReport analyze(File apk) throws Exception {
        FlowReport report = new FlowReport();
        try (ZipFile zip = new ZipFile(apk)) {
            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr != null) {
                try (InputStream is = zip.getInputStream(manHdr)) {
                    AndroidManifestBlock manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAll(is)));
                    if (manifest.getPackageName() != null) report.packageName = manifest.getPackageName();
                    parseManifestComponents(manifest, report);
                }
            }
            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory()) continue;
                String name = fh.getFileName();
                if (name == null) continue;
                if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    report.dexCount++;
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    int lastSlash = name.lastIndexOf('/');
                    report.nativeLibs.add(lastSlash >= 0 ? name.substring(lastSlash + 1) : name);
                }
            }
        }

        long t0 = System.currentTimeMillis();
        Map<Integer, String> reusableConstStrings = new HashMap<>(16);
        final int MAX_APP_CLASSES = 3000;
        try {
            MultiDexContainer<? extends DexBackedDexFile> container = DexFileFactory.loadDexContainer(apk, null);
            for (String entryName : container.getDexEntryNames()) {
                MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
                if (entry == null) continue;
                DexBackedDexFile dex = entry.getDexFile();
                for (ClassDef cd : dex.getClasses()) {
                    report.totalClasses++;
                    if (report.scannedClasses >= MAX_APP_CLASSES) continue;
                    String type = cd.getType();
                    if (isFrameworkClass(type)) continue;
                    report.scannedClasses++;
                    String clsName = toJavaName(type);
                    inspectClassMethods(cd, clsName, report, reusableConstStrings);
                }
            }
        } catch (Throwable ignored) {
        }
        report.elapsedMs = Math.max(1L, System.currentTimeMillis() - t0);
        return report;
    }

    private static void parseManifestComponents(AndroidManifestBlock manifest, FlowReport report) {
        ResXmlElement app = manifest.getApplicationElement();
        if (app == null) return;
        ResXmlAttribute appNameAttr = app.searchAttributeByResourceId(ATTR_NAME);
        if (appNameAttr != null && appNameAttr.getValueAsString() != null && !appNameAttr.getValueAsString().isEmpty()) {
            report.applicationClass = qualify(report.packageName, appNameAttr.getValueAsString());
        }
        for (java.util.Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
            ResXmlElement el = it.next();
            String tag = el.getName();
            ResXmlAttribute na = el.searchAttributeByResourceId(ATTR_NAME);
            String comp = na != null ? qualify(report.packageName, na.getValueAsString()) : null;
            if (comp == null || comp.isEmpty()) continue;

            if ("activity".equals(tag) || "activity-alias".equals(tag)) {
                report.activities.add(comp);
                if (hasMainLauncherIntentFilter(el) && "(not found)".equals(report.launcherActivity)) {
                    report.launcherActivity = comp;
                }
            } else if ("service".equals(tag)) {
                report.services.add(comp);
            } else if ("receiver".equals(tag)) {
                report.receivers.add(comp);
            } else if ("provider".equals(tag)) {
                report.providers.add(comp);
            }
        }
    }

    private static boolean hasMainLauncherIntentFilter(ResXmlElement el) {
        for (ResXmlElement child : el.listElements("intent-filter")) {
            boolean hasMain = false;
            boolean hasLauncher = false;
            for (ResXmlElement act : child.listElements("action")) {
                ResXmlAttribute na = act.searchAttributeByResourceId(ATTR_NAME);
                if (na != null && "android.intent.action.MAIN".equals(na.getValueAsString())) hasMain = true;
            }
            for (ResXmlElement cat : child.listElements("category")) {
                ResXmlAttribute na = cat.searchAttributeByResourceId(ATTR_NAME);
                if (na != null && "android.intent.category.LAUNCHER".equals(na.getValueAsString())) hasLauncher = true;
            }
            if (hasMain && hasLauncher) return true;
        }
        return false;
    }

    private static void inspectClassMethods(ClassDef cd, String clsName, FlowReport report,
                                            Map<Integer, String> constStrings) {
        boolean hasNative = false;
        for (Method m : cd.getDirectMethods()) {
            if ((m.getAccessFlags() & AccessFlags.NATIVE.getValue()) != 0) hasNative = true;
            scanMethodBehavior(clsName, m, report, constStrings);
        }
        for (Method m : cd.getVirtualMethods()) {
            if ((m.getAccessFlags() & AccessFlags.NATIVE.getValue()) != 0) hasNative = true;
            scanMethodBehavior(clsName, m, report, constStrings);
        }
        if (hasNative && report.nativeMethodClasses.size() < 40) {
            report.nativeMethodClasses.add(clsName);
        }
    }

    private static void scanMethodBehavior(String clsName, Method m, FlowReport report,
                                           Map<Integer, String> constStrings) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return;
        constStrings.clear();
        String mLabel = clsName + "." + m.getName() + "()";

        for (Instruction inst : impl.getInstructions()) {
            Opcode op = inst.getOpcode();
            if ((op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO)
                    && inst instanceof OneRegisterInstruction ori
                    && inst instanceof ReferenceInstruction ri
                    && ri.getReference() instanceof StringReference sr) {
                constStrings.put(ori.getRegisterA(), sr.getString());
                continue;
            }
            if (!(inst instanceof ReferenceInstruction ri) || !(ri.getReference() instanceof MethodReference mr)) {
                continue;
            }
            String owner = mr.getDefiningClass();
            String mName = mr.getName();

            if ("Ljava/lang/System;".equals(owner)
                    && ("loadLibrary".equals(mName) || "load".equals(mName))) {
                String libName = extractFirstArgString(inst, constStrings);
                report.jniLoaders.computeIfAbsent(libName != null ? libName : "(dynamic)", k -> new LinkedHashSet<>())
                        .add(mLabel);
            } else if ((owner.equals("Landroid/content/SharedPreferences;")
                    || owner.equals("Landroid/content/SharedPreferences$Editor;")
                    || owner.equals("Landroid/content/Intent;"))
                    && (mName.startsWith("getBoolean") || mName.startsWith("putBoolean")
                    || mName.equals("getString") || mName.equals("getInt")
                    || mName.equals("getBooleanExtra") || mName.equals("getStringExtra"))) {
                String keyName = extractPrefOrExtraKey(inst, constStrings);
                if (keyName != null && !keyName.isEmpty()) {
                    addBounded(report.flagAndConfigKeys, keyName + " <- " + mLabel + " (" + mName + ")", 50);
                }
            } else if (owner.contains("okhttp") || owner.contains("retrofit")
                    || owner.equals("Ljava/net/HttpURLConnection;")
                    || owner.equals("Ljavax/net/ssl/HttpsURLConnection;")
                    || owner.equals("Landroid/webkit/WebView;")
                    || owner.contains("volley")) {
                addBounded(report.networkControllers, mLabel + " -> " + shortOwner(owner) + "." + mName, 40);
            } else if (owner.startsWith("Ljava/io/File") || owner.equals("Ljava/io/RandomAccessFile;")
                    || owner.startsWith("Ljava/nio/file/") || owner.equals("Landroid/content/ContentResolver;")
                    || owner.equals("Landroid/os/Environment;")) {
                addBounded(report.ioStorageControllers, mLabel + " -> " + shortOwner(owner) + "." + mName, 40);
            } else if (owner.equals("Landroid/database/sqlite/SQLiteDatabase;")
                    || owner.equals("Landroid/content/SharedPreferences;")
                    || owner.equals("Landroid/content/SharedPreferences$Editor;")
                    || owner.contains("room/RoomDatabase")) {
                addBounded(report.databasePrefControllers, mLabel + " -> " + shortOwner(owner) + "." + mName, 40);
            } else if ("setContentView".equals(mName) || owner.equals("Landroid/view/LayoutInflater;")
                    || owner.equals("Landroid/app/Activity;") && "startActivity".equals(mName)) {
                addBounded(report.uiLayoutControllers, mLabel + " -> " + mName, 40);
            } else if (owner.equals("Ljavax/crypto/Cipher;") || owner.equals("Ljava/security/MessageDigest;")
                    || owner.equals("Landroid/content/pm/PackageManager;") && "getPackageInfo".equals(mName)
                    || "requestPermissions".equals(mName) || "checkSelfPermission".equals(mName)) {
                addBounded(report.permissionCryptoControllers, mLabel + " -> " + shortOwner(owner) + "." + mName, 40);
            }
        }
    }

    private static String extractPrefOrExtraKey(Instruction inst, Map<Integer, String> constStrings) {
        if (inst instanceof com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction fri && fri.getRegisterCount() >= 2) {
            return constStrings.get(fri.getRegisterD());
        }
        if (inst instanceof com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction rri && rri.getRegisterCount() >= 2) {
            return constStrings.get(rri.getStartRegister() + 1);
        }
        return null;
    }

    private static String extractFirstArgString(Instruction inst, Map<Integer, String> constStrings) {
        if (inst instanceof com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction fri && fri.getRegisterCount() >= 1) {
            return constStrings.get(fri.getRegisterC());
        }
        if (inst instanceof com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction rri && rri.getRegisterCount() >= 1) {
            return constStrings.get(rri.getStartRegister());
        }
        return null;
    }

    private static void addBounded(Set<String> set, String item, int max) {
        if (set.size() < max) set.add(item);
    }

    private static void showReportDialog(MainActivity activity, DialogUtil dialogUtil, File apk, FlowReport report) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText filterEdit = new EditText(activity);
        filterEdit.setHint("Filter classes, methods, .so libs, .io controllers...");
        filterEdit.setSingleLine(true);
        root.addView(filterEdit);

        TextView tv = new TextView(activity);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(11.5f);
        tv.setTextIsSelectable(true);
        tv.setPadding(0, Math.round(8 * d), 0, Math.round(8 * d));

        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(420 * d)));

        String fullText = formatReport(apk, report);
        tv.setText(fullText);

        filterEdit.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override
            public void afterTextChanged(Editable s) {
                String q = s != null ? s.toString().trim().toLowerCase(Locale.ROOT) : "";
                if (q.isEmpty()) {
                    tv.setText(fullText);
                    return;
                }
                StringBuilder filtered = new StringBuilder();
                for (String line : fullText.split("\n")) {
                    if (line.startsWith("===") || line.toLowerCase(Locale.ROOT).contains(q)) {
                        filtered.append(line).append('\n');
                    }
                }
                tv.setText(filtered.toString());
            }
        });

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("APK Flow & Controller Map")
                .setView(root)
                .setNeutralButton("Copy Map", (dlg, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("APK Flow Map", fullText));
                    Extensions.showMessage(activity, "Copied APK flow map");
                })
                .setPositiveButton("Perf & Bug Fixer", (dlg, w) -> ApkPerformanceFixer.show(activity, dialogUtil, apk))
                .setNegativeButton(android.R.string.cancel, null)
                .show());
    }

    private static String formatReport(File apk, FlowReport r) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== APK ARCHITECTURE OVERVIEW ===\n");
        sb.append("File: ").append(apk.getName()).append("\n");
        sb.append("Package: ").append(r.packageName).append("\n");
        sb.append("DEX files: ").append(r.dexCount).append(" | Total classes: ").append(r.totalClasses)
                .append(" (scanned ").append(r.scannedClasses).append(" app classes in ").append(r.elapsedMs).append("ms)")
                .append(" | Native .so: ").append(r.nativeLibs.size()).append("\n\n");

        sb.append("=== EXECUTION ENTRY FLOW ===\n");
        sb.append("1. Application Bootstrap -> ").append(r.applicationClass).append("\n");
        sb.append("2. Launcher Activity     -> ").append(r.launcherActivity).append("\n");
        sb.append("   Activities: ").append(r.activities.size())
                .append(" | Services: ").append(r.services.size())
                .append(" | Receivers: ").append(r.receivers.size())
                .append(" | Providers: ").append(r.providers.size()).append("\n\n");

        appendSection(sb, "=== NATIVE .SO -> JAVA/KOTLIN JNI BINDINGS ===",
                r.jniLoaders.isEmpty() ? Collections.emptyList() : formatMapEntries(r.jniLoaders));
        appendSet(sb, "=== CLASSES WITH NATIVE JNI METHODS ===", r.nativeMethodClasses);
        appendSet(sb, "=== FILE .IO & STORAGE CONTROLLERS ===", r.ioStorageControllers);
        appendSet(sb, "=== NETWORK / API / WEBVIEW CONTROLLERS ===", r.networkControllers);
        appendSet(sb, "=== DATABASE & PREFS CONTROLLERS ===", r.databasePrefControllers);
        appendSet(sb, "=== UI LAYOUT & SCREEN NAVIGATION CONTROLLERS ===", r.uiLayoutControllers);
        appendSet(sb, "=== CONFIG / PREFS / INTENT FLAGS & KEYS ===", r.flagAndConfigKeys);
        appendSet(sb, "=== CRYPTO / PERMISSIONS / PMS CALLERS ===", r.permissionCryptoControllers);
        appendSection(sb, "=== REGISTERED ACTIVITIES (TOP 25) ===",
                r.activities.size() > 25 ? r.activities.subList(0, 25) : r.activities);
        return sb.toString();
    }

    private static List<String> formatMapEntries(Map<String, Set<String>> map) {
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, Set<String>> e : map.entrySet()) {
            out.add("lib" + e.getKey().replaceFirst("^lib", "") + " <- " + String.join(", ", e.getValue()));
        }
        return out;
    }

    private static void appendSet(StringBuilder sb, String header, Set<String> items) {
        appendSection(sb, header, new ArrayList<>(items));
    }

    private static void appendSection(StringBuilder sb, String header, List<String> items) {
        sb.append(header).append('\n');
        if (items == null || items.isEmpty()) {
            sb.append("  (none detected in non-framework classes)\n\n");
            return;
        }
        for (String item : items) {
            sb.append("  - ").append(item).append('\n');
        }
        sb.append('\n');
    }

    private static boolean isFrameworkClass(String type) {
        if (type == null) return true;
        return type.startsWith("Landroid/") || type.startsWith("Landroidx/")
                || type.startsWith("Ljava/") || type.startsWith("Ljavax/")
                || type.startsWith("Lkotlin/") || type.startsWith("Lkotlinx/")
                || type.startsWith("Lcom/google/") || type.startsWith("Lcom/facebook/")
                || type.startsWith("Lcom/bumptech/") || type.startsWith("Lokhttp3/")
                || type.startsWith("Lretrofit2/") || type.startsWith("Lcom/squareup/")
                || type.startsWith("Lio/reactivex/") || type.startsWith("Lio/flutter/")
                || type.startsWith("Lcom/unity3d/") || type.startsWith("Lorg/apache/")
                || type.startsWith("Lcom/bytedance/") || type.startsWith("Lcom/applovin/")
                || type.startsWith("Lcom/ironsource/");
    }

    private static String toJavaName(String desc) {
        if (desc != null && desc.startsWith("L") && desc.endsWith(";") && desc.length() > 2) {
            return desc.substring(1, desc.length() - 1).replace('/', '.');
        }
        return desc != null ? desc : "";
    }

    private static String shortOwner(String desc) {
        String s = toJavaName(desc);
        int dot = s.lastIndexOf('.');
        return dot >= 0 ? s.substring(dot + 1) : s;
    }

    private static String qualify(String pkg, String name) {
        if (name == null) return "";
        if (name.startsWith(".")) return (pkg != null ? pkg : "") + name;
        if (!name.contains(".") && pkg != null && !pkg.isEmpty()) return pkg + "." + name;
        return name;
    }

    private static byte[] readAll(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }
}
