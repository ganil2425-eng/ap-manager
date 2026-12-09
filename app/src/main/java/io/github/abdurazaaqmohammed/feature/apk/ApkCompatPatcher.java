package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;
import android.os.Build;
import android.text.InputType;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.DexFile;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;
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
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.UiFields;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Cross-Version Android Compatibility Patcher:
 * <ul>
 *   <li>Old APKs -> Android 12â€“16+: bumps {@code targetSdkVersion}, injects missing
 *       {@code android:exported}, applies 16KB ZIP alignment, and enables cleartext /
 *       legacy storage flags where needed.</li>
 *   <li>New APKs -> Older Devices (e.g. Redmi Note 7 Pro API 28/29 or API 21â€“27):
 *       lowers {@code minSdkVersion}, strips split-required constraints, sets
 *       {@code extractNativeLibs="true"}, and scans DEX references for higher-API risks.</li>
 * </ul>
 */
public final class ApkCompatPatcher {

    private static final int ATTR_USES_CLEARTEXT_TRAFFIC = 0x010104ec;
    private static final int ATTR_REQUEST_LEGACY_STORAGE = 0x01010603;

    public static final class CompatReport {
        public String packageName = "";
        public int minSdk;
        public int targetSdk;
        public int missingExportedCount;
        public int splitArtifactCount;
        public int nativeLibCount;
        public final List<String> highApiRisks = new ArrayList<>();
    }

    public static final class Options {
        public boolean setMinSdk;
        public int newMinSdk = 21;
        public boolean setTargetSdk;
        public int newTargetSdk = 28;
        public boolean fixMissingExported = true;
        public boolean stripSplitFlags = true;
        public boolean forceExtractNativeLibs;
        public boolean align16KbAndStoreNative;
        public boolean enableCleartext = true;
        public boolean requestLegacyStorage = true;
    }

    private ApkCompatPatcher() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Analyzing manifest & DEX compatibility...");
        AppExecutors.io().execute(() -> {
            try {
                CompatReport report = inspectApk(apk);
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> showConfigDialog(activity, dialogUtil, apk, report));
            } catch (Exception e) {
                pm.dismiss();
                new ErrorUtil(activity).showError(e);
            }
        });
    }

    public static CompatReport inspectApk(File apk) throws Exception {
        CompatReport report = new CompatReport();
        try (ZipFile zip = new ZipFile(apk)) {
            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr == null) throw new IOException("APK has no AndroidManifest.xml");
            AndroidManifestBlock manifest;
            try (InputStream is = zip.getInputStream(manHdr)) {
                manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAll(is)));
            }
            report.packageName = manifest.getPackageName() != null ? manifest.getPackageName() : "";
            Integer min = manifest.getMinSdkVersion();
            Integer tgt = manifest.getTargetSdkVersion();
            report.minSdk = min != null ? min : 1;
            report.targetSdk = tgt != null ? tgt : report.minSdk;
            report.missingExportedCount = countMissingExported(manifest);
            report.splitArtifactCount = countSplitArtifacts(manifest);

            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh != null && !fh.isDirectory() && fh.getFileName() != null
                        && fh.getFileName().toLowerCase(Locale.ROOT).endsWith(".so")) {
                    report.nativeLibCount++;
                }
            }
        }
        scanHighApiReferences(apk, report.highApiRisks);
        return report;
    }

    private static void showConfigDialog(MainActivity activity, DialogUtil dialogUtil, File apk, CompatReport report) {
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad / 2, pad, pad / 2);

        TextView info = new TextView(activity);
        StringBuilder sb = new StringBuilder();
        sb.append("Package: ").append(report.packageName)
                .append("\nCurrent minSdk: ").append(report.minSdk)
                .append("  |  targetSdk: ").append(report.targetSdk)
                .append("  |  Device API: ").append(Build.VERSION.SDK_INT)
                .append("\nMissing android:exported: ").append(report.missingExportedCount)
                .append("  |  Split gates: ").append(report.splitArtifactCount)
                .append("  |  Native .so: ").append(report.nativeLibCount);
        if (!report.highApiRisks.isEmpty()) {
            sb.append("\n\nHigher-API refs detected (note if downgrading minSdk):");
            for (String risk : report.highApiRisks) {
                sb.append("\n\u2022 ").append(risk);
            }
        }
        info.setText(sb.toString());
        info.setTextSize(12.5f);
        root.addView(info);

        RadioGroup modeGroup = new RadioGroup(activity);
        modeGroup.setPadding(0, pad / 2, 0, pad / 2);
        RadioButton rbOldToNew = new RadioButton(activity);
        rbOldToNew.setText("Make Old APK Run on New Android (13\u201317+)");
        RadioButton rbNewToOld = new RadioButton(activity);
        rbNewToOld.setText("Make Android 15/16 APK Run on Older Device (API " + Math.min(28, Build.VERSION.SDK_INT) + " / 5+ / 7+ / 9+ / 11+)");
        RadioButton rbCustom = new RadioButton(activity);
        rbCustom.setText("Custom Compatibility Tweaks");
        modeGroup.addView(rbOldToNew);
        modeGroup.addView(rbNewToOld);
        modeGroup.addView(rbCustom);
        root.addView(modeGroup);

        TextInputLayout minLayout = UiFields.box(activity, "minSdkVersion (leave blank to keep " + report.minSdk + ")");
        TextInputEditText minInput = new TextInputEditText(minLayout.getContext());
        minInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        minLayout.addView(minInput);
        root.addView(minLayout);

        TextInputLayout tgtLayout = UiFields.box(activity, "targetSdkVersion (leave blank to keep " + report.targetSdk + ")");
        TextInputEditText tgtInput = new TextInputEditText(tgtLayout.getContext());
        tgtInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        tgtLayout.addView(tgtInput);
        root.addView(tgtLayout);

        CheckBox cbExported = new CheckBox(activity);
        cbExported.setText("Auto-add android:exported on components with <intent-filter>");
        CheckBox cbStripSplits = new CheckBox(activity);
        cbStripSplits.setText("Strip isSplitRequired / requiredSplitTypes / <uses-split>");
        CheckBox cbExtractLibs = new CheckBox(activity);
        cbExtractLibs.setText("Set extractNativeLibs=\"true\" (required for Android 5-6 & compat)");
        CheckBox cbAlign16K = new CheckBox(activity);

        TextView presetHdr = new TextView(activity);
        presetHdr.setText("One-Tap Android Version Presets (5+ to 17+):");
        presetHdr.setTextSize(12);
        presetHdr.setPadding(0, pad / 3, 0, pad / 4);
        root.addView(presetHdr);

        android.widget.HorizontalScrollView presetScroll = new android.widget.HorizontalScrollView(activity);
        LinearLayout presetRow = new LinearLayout(activity);
        presetRow.setOrientation(LinearLayout.HORIZONTAL);
        int[][] presets = {
                {21, 0, 1}, // Android 5+ (min 21, extractLibs)
                {24, 0, 1}, // Android 7+ (min 24)
                {28, 0, 1}, // Android 9+ (min 28)
                {30, 0, 1}, // Android 11+ (min 30)
                {33, 0, 0}, // Android 13+ (min 33)
                {0, 35, 0}, // Android 15+ target
                {0, 36, 0}  // Android 16/17+ target
        };
        String[] presetLabels = {"Android 5+", "Android 7+", "Android 9+", "Android 11+", "Android 13+", "Target 15+", "Target 17+"};
        for (int i = 0; i < presetLabels.length; i++) {
            final int pMin = presets[i][0];
            final int pTgt = presets[i][1];
            final boolean pExt = presets[i][2] == 1;
            com.google.android.material.button.MaterialButton btn = new com.google.android.material.button.MaterialButton(activity);
            btn.setText(presetLabels[i]);
            btn.setTextSize(11.5f);
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            blp.setMarginEnd(Math.round(6 * activity.getResources().getDisplayMetrics().density));
            btn.setLayoutParams(blp);
            btn.setOnClickListener(v -> {
                rbCustom.setChecked(true);
                if (pMin > 0) minInput.setText(String.valueOf(pMin));
                if (pTgt > 0) tgtInput.setText(String.valueOf(pTgt));
                cbStripSplits.setChecked(true);
                cbExported.setChecked(true);
                cbExtractLibs.setChecked(pExt);
                cbAlign16K.setChecked(pTgt >= 35);
            });
            presetRow.addView(btn);
        }
        presetScroll.addView(presetRow);
        root.addView(presetScroll);
        cbAlign16K.setText("16KB align uncompressed .so (Android 15/16+ compatibility)");
        CheckBox cbCleartext = new CheckBox(activity);
        cbCleartext.setText("Allow cleartext HTTP & legacy external storage");

        root.addView(cbExported);
        root.addView(cbStripSplits);
        root.addView(cbExtractLibs);
        root.addView(cbAlign16K);
        root.addView(cbCleartext);

        boolean looksOld = report.targetSdk < 28 || report.missingExportedCount > 0;
        if (looksOld || report.minSdk <= Build.VERSION.SDK_INT) {
            rbOldToNew.setChecked(true);
            tgtInput.setText(String.valueOf(Math.max(28, report.targetSdk)));
            cbExported.setChecked(true);
            cbStripSplits.setChecked(report.splitArtifactCount > 0);
            cbExtractLibs.setChecked(false);
            cbAlign16K.setChecked(report.nativeLibCount > 0);
            cbCleartext.setChecked(true);
        } else {
            rbNewToOld.setChecked(true);
            minInput.setText(String.valueOf(Math.min(28, Build.VERSION.SDK_INT)));
            cbExported.setChecked(report.missingExportedCount > 0);
            cbStripSplits.setChecked(true);
            cbExtractLibs.setChecked(true);
            cbAlign16K.setChecked(false);
            cbCleartext.setChecked(false);
        }

        modeGroup.setOnCheckedChangeListener((g, id) -> {
            if (id == rbOldToNew.getId()) {
                minInput.setText("");
                tgtInput.setText(String.valueOf(Math.max(28, report.targetSdk)));
                cbExported.setChecked(true);
                cbExtractLibs.setChecked(false);
                cbAlign16K.setChecked(report.nativeLibCount > 0);
                cbCleartext.setChecked(true);
            } else if (id == rbNewToOld.getId()) {
                minInput.setText(String.valueOf(Math.min(28, Build.VERSION.SDK_INT)));
                tgtInput.setText("");
                cbStripSplits.setChecked(true);
                cbExtractLibs.setChecked(true);
                cbAlign16K.setChecked(false);
            }
        });

        ScrollView sv = new ScrollView(activity);
        sv.addView(root);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("Cross-Version Compatibility Patcher")
                .setView(sv)
                .setNeutralButton("Permissions & Location", (d, w) ->
                        ApkPermissionPrivacyGuard.show(activity, dialogUtil, apk))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.apply, (d, w) -> {
                    Options opts = new Options();
                    String minTxt = minInput.getText() == null ? "" : minInput.getText().toString().trim();
                    String tgtTxt = tgtInput.getText() == null ? "" : tgtInput.getText().toString().trim();
                    if (!minTxt.isEmpty()) {
                        try {
                            opts.newMinSdk = Math.max(14, Math.min(36, Integer.parseInt(minTxt)));
                            opts.setMinSdk = true;
                        } catch (NumberFormatException ignored) {}
                    }
                    if (!tgtTxt.isEmpty()) {
                        try {
                            opts.newTargetSdk = Math.max(14, Math.min(36, Integer.parseInt(tgtTxt)));
                            opts.setTargetSdk = true;
                        } catch (NumberFormatException ignored) {}
                    }
                    opts.fixMissingExported = cbExported.isChecked();
                    opts.stripSplitFlags = cbStripSplits.isChecked();
                    opts.forceExtractNativeLibs = cbExtractLibs.isChecked();
                    opts.align16KbAndStoreNative = cbAlign16K.isChecked();
                    opts.enableCleartext = cbCleartext.isChecked();
                    opts.requestLegacyStorage = cbCleartext.isChecked();

                    SignWrapper.requireAuth(activity, sw -> {
                        ProgressManager pm = new ProgressManager(activity, true).show();
                        pm.setText("Applying compatibility patches...");
                        AppExecutors.io().execute(() -> {
                            File unsigned = null;
                            try {
                                List<String> changes = new ArrayList<>();
                                unsigned = patch(activity, apk, opts, changes);
                                File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(),
                                        apk.getName().replaceFirst("(?i)\\.apk$", "") + "_compat_signed.apk"));
                                sw.signApk(unsigned, signed);
                                unsigned.delete();
                                PatchAuditLog.record(activity, apk.getName(), "Compatibility Patch",
                                        String.join("; ", changes),
                                        "Output: " + signed.getAbsolutePath());
                                pm.dismiss();
                                AppExecutors.runOnUiIfAlive(activity, () -> {
                                    Extensions.showMessage(activity, "Patched: " + signed.getName());
                                    activity.refreshAllPanes();
                                });
                            } catch (Exception e) {
                                if (unsigned != null && unsigned.exists()) unsigned.delete();
                                pm.dismiss();
                                new ErrorUtil(activity).showError(e);
                            }
                        });
                    });
                }));
    }

    public static File patch(Context context, File inputApk, Options opts, List<String> changeLog) throws Exception {
        if (context == null || inputApk == null || !inputApk.isFile()) {
            throw new IOException("Invalid APK file");
        }
        File workDir = new File(context.getCacheDir(), "compatpatch_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }
        try (ZipFile zip = new ZipFile(inputApk)) {
            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr == null) throw new IOException("APK has no AndroidManifest.xml");

            AndroidManifestBlock manifest;
            try (InputStream is = zip.getInputStream(manHdr)) {
                manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAll(is)));
            }

            if (opts.setMinSdk) {
                Integer oldMin = manifest.getMinSdkVersion();
                manifest.setMinSdkVersion(opts.newMinSdk);
                if (changeLog != null) changeLog.add("minSdkVersion: " + oldMin + " -> " + opts.newMinSdk);
            }
            if (opts.setTargetSdk) {
                Integer oldTgt = manifest.getTargetSdkVersion();
                manifest.setTargetSdkVersion(opts.newTargetSdk);
                if (changeLog != null) changeLog.add("targetSdkVersion: " + oldTgt + " -> " + opts.newTargetSdk);
            }
            if (opts.fixMissingExported) {
                int added = addMissingExported(manifest);
                if (added > 0 && changeLog != null) changeLog.add("Added android:exported on " + added + " components");
            }
            if (opts.stripSplitFlags) {
                int stripped = stripSplitConstraints(manifest);
                if (stripped > 0 && changeLog != null) changeLog.add("Removed " + stripped + " split constraints");
            }

            ResXmlElement appEl = manifest.getOrCreateApplicationElement();
            boolean needExtractForOldSdk = opts.setMinSdk && opts.newMinSdk < 23;
            if (opts.forceExtractNativeLibs || needExtractForOldSdk) {
                manifest.setExtractNativeLibs(true);
                if (changeLog != null) changeLog.add("extractNativeLibs=true"
                        + (needExtractForOldSdk ? " (auto-enabled for minSdk < 23)" : ""));
            } else if (opts.align16KbAndStoreNative) {
                manifest.setExtractNativeLibs(false);
                if (changeLog != null) changeLog.add("extractNativeLibs=false + 16KB align");
            }
            if (opts.enableCleartext) {
                appEl.getOrCreateAndroidAttribute("usesCleartextTraffic", ATTR_USES_CLEARTEXT_TRAFFIC)
                        .setValueAsBoolean(true);
                if (changeLog != null) changeLog.add("usesCleartextTraffic=true");
            }
            if (opts.requestLegacyStorage) {
                appEl.getOrCreateAndroidAttribute("requestLegacyExternalStorage", ATTR_REQUEST_LEGACY_STORAGE)
                        .setValueAsBoolean(true);
            }

            manifest.refresh();
            File patchedManifest = new File(workDir, "AndroidManifest.xml");
            manifest.writeBytes(patchedManifest);

            Map<String, File> replacements = Collections.singletonMap("AndroidManifest.xml", patchedManifest);
            String base = inputApk.getName().replaceFirst("(?i)\\.apk$", "");
            File outApk = FileUtils.getUnusedFile(new File(context.getCacheDir(), base + "_compat_unsigned.apk"));
            boolean storeNative = opts.align16KbAndStoreNative && !opts.forceExtractNativeLibs
                    && !(opts.setMinSdk && opts.newMinSdk < 23);
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, null, null, storeNative);
            if (changeLog != null && changeLog.isEmpty()) changeLog.add("Rebuilt & aligned APK");
            return outApk;
        } finally {
            deleteDir(workDir);
        }
    }

    private static int countMissingExported(AndroidManifestBlock manifest) {
        ResXmlElement app = manifest.getApplicationElement();
        if (app == null) return 0;
        int count = 0;
        for (ResXmlNode node : iterable(app)) {
            if (!(node instanceof ResXmlElement el)) continue;
            if (!isExportedComponentTag(el.getName())) continue;
            if (el.searchAttributeByResourceId(AndroidManifest.ID_exported) == null
                    && el.searchAttributeByName(AndroidManifest.NAME_exported) == null) {
                count++;
            }
        }
        return count;
    }

    private static int addMissingExported(AndroidManifestBlock manifest) {
        ResXmlElement app = manifest.getApplicationElement();
        if (app == null) return 0;
        int fixed = 0;
        for (ResXmlNode node : iterable(app)) {
            if (!(node instanceof ResXmlElement el)) continue;
            if (!isExportedComponentTag(el.getName())) continue;
            if (el.searchAttributeByResourceId(AndroidManifest.ID_exported) != null
                    || el.searchAttributeByName(AndroidManifest.NAME_exported) != null) {
                continue;
            }
            boolean hasIntentFilter = hasChildTag(el, AndroidManifest.TAG_intent_filter);
            el.getOrCreateAndroidAttribute(AndroidManifest.NAME_exported, AndroidManifest.ID_exported)
                    .setValueAsBoolean(hasIntentFilter);
            fixed++;
        }
        return fixed;
    }

    private static int countSplitArtifacts(AndroidManifestBlock manifest) {
        int count = 0;
        ResXmlElement root = manifest.getManifestElement();
        if (root != null) {
            for (ResXmlNode node : iterable(root)) {
                if (node instanceof ResXmlElement el && AndroidManifest.TAG_uses_split.equals(el.getName())) {
                    count++;
                }
            }
        }
        ResXmlElement app = manifest.getApplicationElement();
        if (app != null) {
            if (app.searchAttributeByResourceId(AndroidManifest.ID_isSplitRequired) != null) count++;
            if (app.searchAttributeByResourceId(AndroidManifest.ID_requiredSplitTypes) != null) count++;
            if (app.searchAttributeByResourceId(AndroidManifest.ID_splitTypes) != null) count++;
        }
        return count;
    }

    private static int stripSplitConstraints(AndroidManifestBlock manifest) {
        int count = 0;
        ResXmlElement root = manifest.getManifestElement();
        if (root != null) {
            List<ResXmlElement> toRemove = new ArrayList<>();
            for (ResXmlNode node : iterable(root)) {
                if (node instanceof ResXmlElement el && AndroidManifest.TAG_uses_split.equals(el.getName())) {
                    toRemove.add(el);
                }
            }
            for (ResXmlElement el : toRemove) {
                root.remove(el);
                count++;
            }
            if (root.removeAttributesWithId(AndroidManifest.ID_requiredSplitTypes)) count++;
            if (root.removeAttributesWithId(AndroidManifest.ID_splitTypes)) count++;
        }
        ResXmlElement app = manifest.getApplicationElement();
        if (app != null) {
            if (app.removeAttributesWithId(AndroidManifest.ID_isSplitRequired)) count++;
            if (app.removeAttributesWithId(AndroidManifest.ID_requiredSplitTypes)) count++;
            if (app.removeAttributesWithId(AndroidManifest.ID_splitTypes)) count++;
        }
        return count;
    }

    private static boolean isExportedComponentTag(String tag) {
        return AndroidManifest.TAG_activity.equals(tag)
                || AndroidManifest.TAG_activity_alias.equals(tag)
                || AndroidManifest.TAG_service.equals(tag)
                || AndroidManifest.TAG_receiver.equals(tag)
                || AndroidManifest.TAG_provider.equals(tag);
    }

    private static boolean hasChildTag(ResXmlElement parent, String name) {
        for (ResXmlNode child : iterable(parent)) {
            if (child instanceof ResXmlElement el && name.equals(el.getName())) {
                return true;
            }
        }
        return false;
    }

    private static Iterable<ResXmlNode> iterable(ResXmlElement el) {
        return el::iterator;
    }

    private static void scanHighApiReferences(File apk, List<String> out) {
        Set<String> found = new LinkedHashSet<>();
        try {
            MultiDexContainer<? extends com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile> container =
                    DexFileFactory.loadDexContainer(apk, null);
            int inspected = 0;
            for (String entryName : container.getDexEntryNames()) {
                MultiDexContainer.DexEntry<? extends com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile> entry =
                        container.getEntry(entryName);
                if (entry == null) continue;
                com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile df = entry.getDexFile();
                for (ClassDef cd : df.getClasses()) {
                    String type = cd.getType();
                    if (type.startsWith("Landroid/") || type.startsWith("Landroidx/")) continue;
                    inspected++;
                    if (inspected > 1800) break;
                }
                for (Reference ref : df.getTypeReferences()) {
                    String s = ref.toString();
                    if (s.equals("Landroid/app/NotificationChannel;")) found.add("API 26+ (NotificationChannel)");
                    else if (s.equals("Ljava/nio/file/Files;")) found.add("API 26+ (java.nio.file.Files)");
                    else if (s.equals("Landroid/content/pm/SigningInfo;")) found.add("API 28+ (SigningInfo)");
                    else if (s.equals("Landroid/hardware/biometrics/BiometricPrompt;")) found.add("API 28+ (BiometricPrompt)");
                    else if (s.equals("Landroid/os/OutcomeReceiver;")) found.add("API 31+ (OutcomeReceiver)");
                    else if (s.equals("Landroid/window/OnBackInvokedCallback;")) found.add("API 33+ (PredictiveBack)");
                    else if (s.startsWith("Landroid/health/connect/")) found.add("API 34+ (HealthConnect)");
                    else if (s.equals("Landroid/app/ForegroundServiceStartNotAllowedException;")) found.add("API 31+ (ForegroundServiceStart)");
                    else if (s.contains("ActivityResultContracts$PickVisualMedia")) found.add("AndroidX/API 33+ (PhotoPicker)");
                    if (found.size() >= 10) break;
                }
                if (found.size() >= 10) break;
            }
        } catch (Throwable ignored) {}
        out.addAll(found);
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
            for (File c : children) {
                if (c.isDirectory()) deleteDir(c);
                else c.delete();
            }
        }
        dir.delete();
    }
}
