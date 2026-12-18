package io.github.ap_manager.feature.apk;

import android.content.Context;
import android.widget.CheckBox;
import android.widget.LinearLayout;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31i;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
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
import io.github.ap_manager.ui.common.util.DialogUtil;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.io.FileUtils;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.misc.ErrorUtil;
import io.github.ap_manager.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Privacy & Telemetry Sanitizer for target APKs:
 * <ul>
 *   <li>Neutralizes 3rd-party analytics/telemetry SDK calls (Firebase Analytics/Crashlytics, AppsFlyer, Adjust, Mixpanel, Amplitude, Segment, Sentry, Bugsnag, OneSignal, etc.)</li>
 *   <li>Blanks Advertising ID &amp; optional Telephony device identifiers</li>
 *   <li>Sinkholes known tracking/telemetry URLs to {@code http://127.0.0.1:0}</li>
 *   <li>Strips AD_ID / AdServices permissions &amp; telemetry metadata from {@code AndroidManifest.xml}</li>
 * </ul>
 */
public final class ApkTelemetrySanitizer {

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_ENABLED = 0x0101000e;

    public static final class Options {
        public boolean stripAnalyticsSdks = true;
        public boolean blankAdAndDeviceIds = true;
        public boolean sinkholeTelemetryDomains = true;
        public boolean stripLogs = false;
        public boolean sanitizeManifest = true;
    }

    public static final class Result {
        public final File outputApk;
        public final int dexMutations;
        public final int domainsSinkholed;
        public final int manifestChanges;

        Result(File outputApk, int dexMutations, int domainsSinkholed, int manifestChanges) {
            this.outputApk = outputApk;
            this.dexMutations = dexMutations;
            this.domainsSinkholed = domainsSinkholed;
            this.manifestChanges = manifestChanges;
        }
    }

    private static final String[] TRACKER_SDK_PREFIXES = {
            "Lcom/google/firebase/analytics/",
            "Lcom/google/firebase/crashlytics/",
            "Lcom/google/firebase/perf/",
            "Lcom/google/android/gms/measurement/",
            "Lcom/appsflyer/",
            "Lcom/adjust/sdk/",
            "Lio/branch/",
            "Lcom/mixpanel/",
            "Lcom/amplitude/",
            "Lcom/segment/",
            "Lcom/flurry/",
            "Lly/count/android/",
            "Lcom/onesignal/",
            "Lio/sentry/",
            "Lcom/bugsnag/",
            "Lcom/yandex/metrica/",
            "Lio/appmetrica/",
            "Lcom/facebook/appevents/",
            "Lcom/microsoft/appcenter/analytics/",
            "Lcom/microsoft/appcenter/crashes/"
    };

    private static final String[] TELEMETRY_DOMAINS = {
            "app-measurement.com",
            "firebase-settings.crashlytics.com",
            "reports.crashlytics.com",
            "firebaselogging.googleapis.com",
            "api.amplitude.com",
            "api2.amplitude.com",
            "api.mixpanel.com",
            "api.segment.io",
            "cdn.segment.com",
            "in.appcenter.ms",
            "sentry.io",
            "notify.bugsnag.com",
            "appsflyer.com",
            "appsflyersdk.com",
            "adjust.com",
            "branch.io",
            "onesignal.com",
            "appmetrica.yandex.net"
    };

    private static final Set<String> TELEPHONY_BLANK_METHODS = new HashSet<>(Arrays.asList(
            "getDeviceId", "getImei", "getMeid", "getSubscriberId", "getSimSerialNumber"
    ));

    private static final Set<String> TRACKING_PERMISSIONS = new HashSet<>(Arrays.asList(
            "com.google.android.gms.permission.AD_ID",
            "android.permission.ACCESS_ADSERVICES_AD_ID",
            "android.permission.ACCESS_ADSERVICES_ATTRIBUTION",
            "android.permission.ACCESS_ADSERVICES_TOPICS",
            "android.permission.ACCESS_ADSERVICES_CUSTOM_AUDIENCE"
    ));

    private ApkTelemetrySanitizer() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad / 2, pad, pad / 2);

        CheckBox cbSdks = new CheckBox(activity);
        cbSdks.setText(R.string.telemetry_opt_sdks);
        cbSdks.setChecked(true);
        layout.addView(cbSdks);

        CheckBox cbIds = new CheckBox(activity);
        cbIds.setText(R.string.telemetry_opt_ids);
        cbIds.setChecked(true);
        layout.addView(cbIds);

        CheckBox cbDomains = new CheckBox(activity);
        cbDomains.setText(R.string.telemetry_opt_domains);
        cbDomains.setChecked(true);
        layout.addView(cbDomains);

        CheckBox cbManifest = new CheckBox(activity);
        cbManifest.setText(R.string.telemetry_opt_manifest);
        cbManifest.setChecked(true);
        layout.addView(cbManifest);

        CheckBox cbLogs = new CheckBox(activity);
        cbLogs.setText(R.string.telemetry_opt_logs);
        cbLogs.setChecked(false);
        layout.addView(cbLogs);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle(R.string.remove_telemetry)
                .setView(layout)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.apply, (d, w) -> {
                    Options opts = new Options();
                    opts.stripAnalyticsSdks = cbSdks.isChecked();
                    opts.blankAdAndDeviceIds = cbIds.isChecked();
                    opts.sinkholeTelemetryDomains = cbDomains.isChecked();
                    opts.sanitizeManifest = cbManifest.isChecked();
                    opts.stripLogs = cbLogs.isChecked();
                    if (!opts.stripAnalyticsSdks && !opts.blankAdAndDeviceIds
                            && !opts.sinkholeTelemetryDomains && !opts.sanitizeManifest && !opts.stripLogs) {
                        return;
                    }
                    SignWrapper.requireAuth(activity, sw -> {
                        ProgressManager pm = new ProgressManager(activity, true).show();
                        pm.setText(activity.getString(R.string.remove_telemetry));
                        AppExecutors.io().execute(() -> {
                            File unsigned = null;
                            try {
                                Result res = sanitizeApk(activity, apk, opts);
                                int total = res.dexMutations + res.domainsSinkholed + res.manifestChanges;
                                if (total == 0 || res.outputApk == null) {
                                    pm.dismiss();
                                    AppExecutors.runOnUiIfAlive(activity, () ->
                                            Extensions.showMessage(activity, R.string.telemetry_none_found));
                                    return;
                                }
                                unsigned = res.outputApk;
                                File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(),
                                        apk.getName().replaceFirst("(?i)\\.apk$", "") + "_privacy_signed.apk"));
                                sw.signApk(unsigned, signed);
                                unsigned.delete();
                                pm.dismiss();
                                AppExecutors.runOnUiIfAlive(activity, () -> {
                                    Extensions.showMessage(activity, activity.getString(
                                            R.string.telemetry_done,
                                            res.dexMutations, res.domainsSinkholed, res.manifestChanges, signed.getName()));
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

    public static Result sanitizeApk(Context context, File inputApk, Options opts) throws Exception {
        if (context == null || inputApk == null || !inputApk.isFile()) {
            throw new IOException("Invalid APK file");
        }
        File workDir = new File(context.getCacheDir(), "privacy_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }

        int totalDexMutations = 0;
        int totalDomains = 0;
        int manifestChanges = 0;
        Map<String, File> replacements = new HashMap<>();
        Set<String> skipEntries = new HashSet<>();

        try (ZipFile zip = new ZipFile(inputApk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
                String name = fh.getFileName();
                if (name == null) continue;
                if (opts.sanitizeManifest && (name.startsWith("firebase-") || name.startsWith("play-services-measurement")
                        || name.equals("crashlytics-build.properties")) && name.endsWith(".properties")) {
                    skipEntries.add(name);
                    continue;
                }
                if (!name.startsWith("classes") || !name.endsWith(".dex") || name.contains("/")) {
                    continue;
                }
                File dexIn = new File(workDir, name);
                try (InputStream is = zip.getInputStream(fh);
                     FileOutputStream fos = new FileOutputStream(dexIn)) {
                    byte[] buf = new byte[32768];
                    int n;
                    while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
                }
                File dexOut = new File(workDir, "priv_" + name);
                int[] counts = {0, 0};
                if (patchDex(dexIn, dexOut, opts, counts)) {
                    totalDexMutations += counts[0];
                    totalDomains += counts[1];
                    replacements.put(name, dexOut);
                }
            }

            if (opts.sanitizeManifest) {
                File patchedMan = new File(workDir, "AndroidManifest.xml");
                manifestChanges = sanitizeManifest(zip, patchedMan);
                if (manifestChanges > 0) {
                    replacements.put("AndroidManifest.xml", patchedMan);
                }
            }

            if (totalDexMutations == 0 && totalDomains == 0 && manifestChanges == 0 && skipEntries.isEmpty()) {
                return new Result(null, 0, 0, 0);
            }

            String base = inputApk.getName().replaceFirst("(?i)\\.apk$", "");
            File outApk = FileUtils.getUnusedFile(new File(inputApk.getParentFile(), base + "_privacy.apk"));
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, null, skipEntries);
            return new Result(outApk, totalDexMutations, totalDomains, manifestChanges);
        } finally {
            deleteDir(workDir);
        }
    }

    private static boolean patchDex(File dexIn, File dexOut, Options opts, int[] counts) throws Exception {
        DexBackedDexFile dex = DexFileFactory.loadDexFile(dexIn, null);
        DexPool pool = new DexPool(dex.getOpcodes());
        boolean anyChanged = false;

        for (ClassDef cd : dex.getClasses()) {
            String type = cd.getType();
            boolean skipFramework = type.startsWith("Landroid/") || type.startsWith("Landroidx/")
                    || type.startsWith("Lcom/google/android/material/");

            boolean classChanged = false;
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();

            for (Method m : cd.getDirectMethods()) {
                Method pm = skipFramework ? m : patchMethod(m, opts, counts);
                if (pm != m) classChanged = true;
                direct.add(pm);
            }
            for (Method m : cd.getVirtualMethods()) {
                Method pm = skipFramework ? m : patchMethod(m, opts, counts);
                if (pm != m) classChanged = true;
                virtual.add(pm);
            }

            if (classChanged) {
                anyChanged = true;
                pool.internClass(new ImmutableClassDef(
                        cd.getType(), cd.getAccessFlags(), cd.getSuperclass(),
                        cd.getInterfaces(), cd.getSourceFile(), cd.getAnnotations(),
                        cd.getStaticFields(), cd.getInstanceFields(), direct, virtual));
            } else {
                pool.internClass(cd);
            }
        }

        if (!anyChanged) return false;
        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        try (FileOutputStream fos = new FileOutputStream(dexOut)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return true;
    }

    private static Method patchMethod(Method m, Options opts, int[] counts) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return m;

        List<Instruction> orig = new ArrayList<>();
        for (Instruction inst : impl.getInstructions()) orig.add(inst);
        if (orig.isEmpty()) return m;

        MutableMethodImplementation mut = null;
        for (int i = 0; i < orig.size(); i++) {
            Instruction inst = orig.get(i);
            Opcode op = inst.getOpcode();

            // 1. Domain sinkholing on const-string
            if (opts.sinkholeTelemetryDomains
                    && (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO)
                    && inst instanceof OneRegisterInstruction ori
                    && inst instanceof ReferenceInstruction ri
                    && ri.getReference() instanceof StringReference sr) {
                String str = sr.getString();
                if (isTelemetryUrl(str)) {
                    if (mut == null) mut = new MutableMethodImplementation(impl);
                    // Use non-TLS unroutable sinkhole to fail fast cleanly without SSL handshake stalls
                    ImmutableStringReference sink = new ImmutableStringReference("http://127.0.0.1:0");
                    mut.replaceInstruction(i, op == Opcode.CONST_STRING_JUMBO
                            ? new BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, ori.getRegisterA(), sink)
                            : new BuilderInstruction21c(Opcode.CONST_STRING, ori.getRegisterA(), sink));
                    counts[1]++;
                    continue;
                }
            }

            // 2. Method invoke patches
            if (!(inst instanceof ReferenceInstruction ri) || !(ri.getReference() instanceof MethodReference mr)) {
                continue;
            }
            if (!isInvoke(op)) continue;

            String owner = mr.getDefiningClass();
            String name = mr.getName();
            String ret = mr.getReturnType();

            // 2a. Analytics SDK void methods (never NOP <init>/<clinit> constructors -> prevents VerifyError!)
            if (opts.stripAnalyticsSdks && "V".equals(ret)
                    && !"<init>".equals(name) && !"<clinit>".equals(name)
                    && isTrackerSdk(owner) && !hasCallbackParam(mr)) {
                if (mut == null) mut = new MutableMethodImplementation(impl);
                mut.replaceInstruction(i, new BuilderInstruction10x(Opcode.NOP));
                counts[0]++;
                continue;
            }

            // 2b. android.util.Log.*
            if (opts.stripLogs && "Landroid/util/Log;".equals(owner)
                    && ("v".equals(name) || "i".equals(name) || "d".equals(name)
                    || "w".equals(name) || "e".equals(name) || "wtf".equals(name) || "println".equals(name))) {
                if (mut == null) mut = new MutableMethodImplementation(impl);
                mut.replaceInstruction(i, new BuilderInstruction10x(Opcode.NOP));
                if (i + 1 < orig.size() && orig.get(i + 1).getOpcode() == Opcode.MOVE_RESULT
                        && orig.get(i + 1) instanceof OneRegisterInstruction nextOri) {
                    mut.replaceInstruction(i + 1, constZeroInstruction(nextOri.getRegisterA(), 0));
                }
                counts[0]++;
                continue;
            }

            // 2c. AdvertisingIdClient$Info & TelephonyManager blanking
            if (opts.blankAdAndDeviceIds && i + 1 < orig.size()) {
                Instruction next = orig.get(i + 1);
                if ("Lcom/google/android/gms/ads/identifier/AdvertisingIdClient$Info;".equals(owner)) {
                    if ("getId".equals(name) && next.getOpcode() == Opcode.MOVE_RESULT_OBJECT
                            && next instanceof OneRegisterInstruction nextOri) {
                        if (mut == null) mut = new MutableMethodImplementation(impl);
                        mut.replaceInstruction(i, new BuilderInstruction10x(Opcode.NOP));
                        mut.replaceInstruction(i + 1, blankStringInstruction(nextOri.getRegisterA()));
                        counts[0]++;
                    } else if ("isLimitAdTrackingEnabled".equals(name) && next.getOpcode() == Opcode.MOVE_RESULT
                            && next instanceof OneRegisterInstruction nextOri) {
                        if (mut == null) mut = new MutableMethodImplementation(impl);
                        mut.replaceInstruction(i, new BuilderInstruction10x(Opcode.NOP));
                        mut.replaceInstruction(i + 1, constZeroInstruction(nextOri.getRegisterA(), 1));
                        counts[0]++;
                    }
                } else if ("Landroid/telephony/TelephonyManager;".equals(owner)
                        && TELEPHONY_BLANK_METHODS.contains(name)
                        && next.getOpcode() == Opcode.MOVE_RESULT_OBJECT
                        && next instanceof OneRegisterInstruction nextOri) {
                    if (mut == null) mut = new MutableMethodImplementation(impl);
                    mut.replaceInstruction(i, new BuilderInstruction10x(Opcode.NOP));
                    mut.replaceInstruction(i + 1, blankStringInstruction(nextOri.getRegisterA()));
                    counts[0]++;
                }
            }
        }

        if (mut == null) return m;
        return new ImmutableMethod(
                m.getDefiningClass(), m.getName(), m.getParameters(), m.getReturnType(),
                m.getAccessFlags(), m.getAnnotations(), m.getHiddenApiRestrictions(), mut);
    }

    private static BuilderInstruction blankStringInstruction(int reg) {
        ImmutableStringReference empty = new ImmutableStringReference("");
        return reg <= 255
                ? new BuilderInstruction21c(Opcode.CONST_STRING, reg, empty)
                : new BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, reg, empty);
    }

    private static BuilderInstruction constZeroInstruction(int reg, int literal) {
        if (reg <= 15) {
            return new BuilderInstruction11n(Opcode.CONST_4, reg, literal);
        } else if (reg <= 255) {
            return new BuilderInstruction21s(Opcode.CONST_16, reg, literal);
        }
        return new BuilderInstruction31i(Opcode.CONST, reg, literal);
    }

    private static boolean isInvoke(Opcode op) {
        return op == Opcode.INVOKE_VIRTUAL || op == Opcode.INVOKE_STATIC
                || op == Opcode.INVOKE_DIRECT || op == Opcode.INVOKE_INTERFACE
                || op == Opcode.INVOKE_VIRTUAL_RANGE || op == Opcode.INVOKE_STATIC_RANGE
                || op == Opcode.INVOKE_DIRECT_RANGE || op == Opcode.INVOKE_INTERFACE_RANGE;
    }

    private static boolean isTrackerSdk(String owner) {
        for (String p : TRACKER_SDK_PREFIXES) {
            if (owner.startsWith(p)) return true;
        }
        return false;
    }

    private static boolean hasCallbackParam(MethodReference mr) {
        for (CharSequence p : mr.getParameterTypes()) {
            String ps = p.toString().toLowerCase(Locale.ROOT);
            if (ps.contains("listener") || ps.contains("callback") || ps.contains("runnable") || ps.contains("handler")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isTelemetryUrl(String s) {
        if (s == null || s.length() < 10) return false;
        String lower = s.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) return false;
        for (String domain : TELEMETRY_DOMAINS) {
            if (lower.contains(domain)) return true;
        }
        return false;
    }

    private static int sanitizeManifest(ZipFile zip, File out) throws Exception {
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

        int changes = 0;
        List<ResXmlElement> permsToRemove = new ArrayList<>();
        for (Iterator<ResXmlElement> it = manifest.getManifestElement().getElements(); it.hasNext(); ) {
            ResXmlElement el = it.next();
            if (!"uses-permission".equals(el.getName())) continue;
            ResXmlAttribute attr = el.searchAttributeByResourceId(ATTR_NAME);
            String perm = attr != null ? attr.getValueAsString() : null;
            if (perm != null && TRACKING_PERMISSIONS.contains(perm)) {
                permsToRemove.add(el);
            }
        }
        for (ResXmlElement el : permsToRemove) {
            manifest.getManifestElement().remove(el);
            changes++;
        }

        ResXmlElement app = manifest.getApplicationElement();
        if (app != null) {
            for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                ResXmlElement el = it.next();
                String tag = el.getName();
                if (!"service".equals(tag) && !"receiver".equals(tag)) continue;
                ResXmlAttribute attr = el.searchAttributeByResourceId(ATTR_NAME);
                String name = attr != null ? attr.getValueAsString() : null;
                if (name == null) continue;
                if (name.contains("AppMeasurement") || name.contains("Crashlytics")
                        || name.contains("Analytics") || name.contains("AppsFlyer")
                        || name.contains("Adjust")) {
                    el.getOrCreateAndroidAttribute("enabled", ATTR_ENABLED).setValueAsBoolean(false);
                    changes++;
                }
            }
        }

        if (changes > 0) {
            manifest.refresh();
            manifest.writeBytes(out);
        }
        return changes;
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
