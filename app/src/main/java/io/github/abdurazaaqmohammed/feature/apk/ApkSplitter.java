package io.github.abdurazaaqmohammed.feature.apk;

import android.content.SharedPreferences;
import android.os.Build;
import android.graphics.Typeface;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.preference.PreferenceManager;

import com.google.android.material.checkbox.MaterialCheckBox;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.reandroid.apk.APKLogger;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlElement;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;
import net.lingala.zip4j.model.ZipParameters;
import net.lingala.zip4j.model.enums.CompressionMethod;

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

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
 * Converts a universal/fat APK into a standards-compliant {@code .apks} split bundle:
 * generates {@code base.apk} + per-ABI {@code split_config.<abi>.apk} archives with valid
 * split {@code AndroidManifest.xml} manifests, 4096-byte page-aligned native libraries,
 * and unified signing via {@link SignWrapper}.
 */
public final class ApkSplitter {

    private static final int ATTR_HAS_CODE = 0x0101000c;

    private ApkSplitter() {
    }

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager scanPm = new ProgressManager(activity, true);
        scanPm.setText(activity.getString(R.string.loading));
        scanPm.show();

        AppExecutors.io().execute(() -> {
            Map<String, List<String>> abiEntries = new LinkedHashMap<>();
            String pkgName = "";
            try (ZipFile zf = new ZipFile(apk)) {
                FileHeader manHeader = zf.getFileHeader("AndroidManifest.xml");
                if (manHeader != null) {
                    byte[] manBytes = readAll(zf.getInputStream(manHeader));
                    AndroidManifestBlock man = AndroidManifestBlock.load(new ByteArrayInputStream(manBytes));
                    if (man.getPackageName() != null) pkgName = man.getPackageName();
                }
                for (FileHeader fh : zf.getFileHeaders()) {
                    if (fh == null || fh.isDirectory()) continue;
                    String name = fh.getFileName();
                    if (name != null && name.startsWith("lib/")) {
                        String rest = name.substring(4);
                        int slash = rest.indexOf('/');
                        if (slash > 0) {
                            String abi = rest.substring(0, slash);
                            abiEntries.computeIfAbsent(abi, k -> new ArrayList<>()).add(name);
                        }
                    }
                }
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, scanPm::dismiss);
                new ErrorUtil(activity).showError(e);
                return;
            }
            AppExecutors.runOnUiIfAlive(activity, scanPm::dismiss);

            final String finalPkg = pkgName;
            AppExecutors.runOnUiIfAlive(activity, () ->
                    showDialogUi(activity, dialogUtil, apk, finalPkg, abiEntries));
        });
    }

    private static void showDialogUi(
            MainActivity activity,
            DialogUtil dialogUtil,
            File apk,
            String pkgName,
            Map<String, List<String>> abiEntries
    ) {
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, 0);

        TextView header = new TextView(activity);
        header.setText(activity.getString(R.string.apk_split_desc,
                pkgName.isEmpty() ? apk.getName() : pkgName, abiEntries.size()));
        header.setPadding(0, 0, 0, Math.round(8 * activity.getResources().getDisplayMetrics().density));
        root.addView(header);

        LinearLayout listHolder = new LinearLayout(activity);
        listHolder.setOrientation(LinearLayout.VERTICAL);
        List<CheckBox> boxes = new ArrayList<>();
        if (abiEntries.isEmpty()) {
            TextView noAbiNote = new TextView(activity);
            noAbiNote.setText("No native ABI splits found â€” universal base.apk will be packaged.");
            noAbiNote.setAlpha(0.75f);
            listHolder.addView(noAbiNote);
        } else {
            for (Map.Entry<String, List<String>> entry : abiEntries.entrySet()) {
                CheckBox cb = new MaterialCheckBox(activity);
                cb.setText(entry.getKey() + " (" + entry.getValue().size() + " .so)");
                cb.setChecked(true);
                cb.setTag(entry.getKey());
                listHolder.addView(cb);
                boxes.add(cb);
            }
        }
        ScrollView sv = new ScrollView(activity);
        sv.addView(listHolder);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                boxes.size() > 3
                        ? Math.round(180 * activity.getResources().getDisplayMetrics().density)
                        : LinearLayout.LayoutParams.WRAP_CONTENT));

        if (boxes.size() > 1) {
            String primaryAbi = Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0
                    ? Build.SUPPORTED_ABIS[0] : "arm64-v8a";
            com.google.android.material.button.MaterialButton btnDeviceAbi =
                    io.github.abdurazaaqmohammed.ui.common.util.UiButtons.create(
                            activity, R.string.apply,
                            io.github.abdurazaaqmohammed.ui.common.util.UiButtons.Variant.TEXT);
            btnDeviceAbi.setText("Only This Device ABI (" + primaryAbi + ")");
            btnDeviceAbi.setOnClickListener(v -> {
                for (CheckBox cb : boxes) {
                    cb.setChecked(primaryAbi.equals(cb.getTag()));
                }
            });
            root.addView(btnDeviceAbi);
        }

        TextView fmtLabel = new TextView(activity);
        fmtLabel.setText("Bundle format:");
        fmtLabel.setTypeface(null, Typeface.BOLD);
        fmtLabel.setPadding(0, Math.round(8 * activity.getResources().getDisplayMetrics().density), 0, 0);
        root.addView(fmtLabel);

        RadioGroup formatGroup = new RadioGroup(activity);
        formatGroup.setOrientation(RadioGroup.HORIZONTAL);
        RadioButton rbApks = new RadioButton(activity);
        rbApks.setText(".apks");
        rbApks.setTag("apks");
        rbApks.setId(android.view.View.generateViewId());
        RadioButton rbApkm = new RadioButton(activity);
        rbApkm.setText(".apkm");
        rbApkm.setTag("apkm");
        rbApkm.setId(android.view.View.generateViewId());
        RadioButton rbXapk = new RadioButton(activity);
        rbXapk.setText(".xapk");
        rbXapk.setTag("xapk");
        rbXapk.setId(android.view.View.generateViewId());
        formatGroup.addView(rbApks);
        formatGroup.addView(rbApkm);
        formatGroup.addView(rbXapk);
        rbApks.setChecked(true);
        root.addView(formatGroup);

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(activity);
        MaterialSwitch autosignSwitch = new MaterialSwitch(activity);
        autosignSwitch.setText(R.string.auto_sign);
        autosignSwitch.setChecked(prefs.getBoolean("autosign", true));
        root.addView(autosignSwitch);

        MaterialAlertDialogBuilder builder = dialogUtil.getDialogBuilder()
                .setTitle("APK to APKS / APKM / XAPK")
                .setView(root)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.split_apk_action, (d, w) -> {
                    List<String> selectedAbis = new ArrayList<>();
                    for (CheckBox cb : boxes) {
                        if (cb.isChecked()) selectedAbis.add((String) cb.getTag());
                    }
                    int checkedId = formatGroup.getCheckedRadioButtonId();
                    RadioButton checkedBtn = formatGroup.findViewById(checkedId);
                    String format = checkedBtn != null && checkedBtn.getTag() != null
                            ? checkedBtn.getTag().toString() : "apks";
                    boolean sign = autosignSwitch.isChecked();
                    prefs.edit().putBoolean("autosign", sign).apply();
                    if (sign) {
                        SignWrapper.requireAuth(activity, sw -> runSplit(activity, apk, selectedAbis, format, sw));
                    } else {
                        runSplit(activity, apk, selectedAbis, format, null);
                    }
                });
        dialogUtil.styleAlertDialog(builder.create());
    }

    private static void runSplit(MainActivity activity, File apk, List<String> selectedAbis, String format, SignWrapper sw) {
        final String outExt = ("apkm".equals(format) || "xapk".equals(format)) ? format : "apks";
        ProgressManager pm = new ProgressManager(activity, true).show();
        APKLogger logger = pm.getLogger();
        AppExecutors.io().execute(() -> {
            File workDir = new File(activity.getCacheDir(), "apksplit_" + UUID.randomUUID());
            try {
                if (!workDir.mkdirs() && !workDir.isDirectory()) {
                    throw new IOException("Cannot create split workspace");
                }
                logger.logMessage("Reading APK manifest & entries...");

                AndroidManifestBlock baseManifest;
                Map<String, List<FileHeader>> abiHeaders = new LinkedHashMap<>();
                for (String abi : selectedAbis) abiHeaders.put(abi, new ArrayList<>());
                Set<String> splitOutPaths = new HashSet<>();

                try (ZipFile zf = new ZipFile(apk)) {
                    FileHeader manHeader = zf.getFileHeader("AndroidManifest.xml");
                    if (manHeader == null) throw new IOException("AndroidManifest.xml not found");
                    baseManifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAll(zf.getInputStream(manHeader))));

                    for (FileHeader fh : zf.getFileHeaders()) {
                        if (fh == null || fh.isDirectory()) continue;
                        String name = fh.getFileName();
                        if (name == null) continue;
                        if (name.startsWith("META-INF/") && (name.endsWith(".SF") || name.endsWith(".RSA")
                                || name.endsWith(".DSA") || name.endsWith(".EC") || "META-INF/MANIFEST.MF".equals(name))) {
                            splitOutPaths.add(name);
                            continue;
                        }
                        for (String abi : selectedAbis) {
                            if (name.startsWith("lib/" + abi + "/")) {
                                abiHeaders.get(abi).add(fh);
                                splitOutPaths.add(name);
                                break;
                            }
                        }
                    }

                    String pkgName = baseManifest.getPackageName();
                    Integer verCode = baseManifest.getVersionCode();
                    String verName = baseManifest.getVersionName();
                    Integer minSdk = baseManifest.getMinSdkVersion();
                    Integer targetSdk = baseManifest.getTargetSdkVersion();

                    // 1. Build clean base.apk without split ABI native libs
                    logger.logMessage("Building base.apk...");
                    File baseApk = new File(workDir, "base.apk");
                    ApkZipAlignUtil.rebuildApk(apk, baseApk, new HashMap<>(), null, null, splitOutPaths);
                    if (sw != null) {
                        logger.logMessage("Signing base.apk...");
                        sw.signApk(baseApk);
                    }

                    List<File> bundleApks = new ArrayList<>();
                    bundleApks.add(baseApk);

                    // 2. Build per-ABI split_config.<abi>.apk
                    for (String abi : selectedAbis) {
                        List<FileHeader> headers = abiHeaders.get(abi);
                        if (headers == null || headers.isEmpty()) continue;

                        String suffix = abi.replace('-', '_');
                        String splitFileName = "split_config." + suffix + ".apk";
                        logger.logMessage("Building " + splitFileName + " (" + headers.size() + " libs)...");

                        byte[] splitManifestBytes = buildSplitManifestBytes(
                                pkgName, verCode, verName, minSdk, targetSdk, "config." + suffix);
                        File rawSplit = new File(workDir, "raw_" + splitFileName);
                        try (ZipOutputStream zos = new ZipOutputStream(new BufferedOutputStream(new FileOutputStream(rawSplit), 65536))) {
                            ZipEntry manEntry = new ZipEntry("AndroidManifest.xml");
                            zos.putNextEntry(manEntry);
                            zos.write(splitManifestBytes);
                            zos.closeEntry();

                            byte[] buf = new byte[65536];
                            for (FileHeader fh : headers) {
                                File tmpSo = File.createTempFile("split_so_", ".tmp", workDir);
                                long soSize = 0L;
                                CRC32 crc = new CRC32();
                                try {
                                    try (InputStream in = zf.getInputStream(fh);
                                         FileOutputStream soFos = new FileOutputStream(tmpSo)) {
                                        int n;
                                        while ((n = in.read(buf)) != -1) {
                                            crc.update(buf, 0, n);
                                            soFos.write(buf, 0, n);
                                            soSize += n;
                                        }
                                    }
                                    ZipEntry entry = new ZipEntry(fh.getFileName());
                                    // Keep .so uncompressed for Android 11+ & direct mmap without OOM
                                    entry.setMethod(ZipEntry.STORED);
                                    entry.setSize(soSize);
                                    entry.setCompressedSize(soSize);
                                    entry.setCrc(crc.getValue());
                                    zos.putNextEntry(entry);
                                    try (java.io.FileInputStream soFis = new java.io.FileInputStream(tmpSo)) {
                                        int n;
                                        while ((n = soFis.read(buf)) != -1) {
                                            zos.write(buf, 0, n);
                                        }
                                    }
                                    zos.closeEntry();
                                } finally {
                                    tmpSo.delete();
                                }
                            }
                        }

                        File finalSplit = new File(workDir, splitFileName);
                        ApkZipAlignUtil.rebuildApk(rawSplit, finalSplit, new HashMap<>(), null, null, Collections.emptySet(), true);
                        rawSplit.delete();

                        if (sw != null) {
                            logger.logMessage("Signing " + splitFileName + "...");
                            sw.signApk(finalSplit);
                        }
                        bundleApks.add(finalSplit);
                    }

                    // 3. Package all APKs + format-specific metadata into <name>.apks/.apkm/.xapk
                    String baseName = apk.getName().replaceFirst("(?i)\\.apk$", "");
                    File outApks = FileUtils.getUnusedFile(new File(apk.getParentFile(), baseName + "." + outExt));
                    logger.logMessage("Packing bundle: " + outApks.getName());

                    try (ZipFile bundleZip = new ZipFile(outApks)) {
                        ZipParameters zp = new ZipParameters();
                        zp.setCompressionMethod(CompressionMethod.STORE);
                        for (File splitFile : bundleApks) {
                            bundleZip.addFile(splitFile, zp);
                        }
                        File metaJson = buildBundleMetadataFile(
                                workDir, outExt, pkgName, verCode, verName, minSdk, targetSdk, selectedAbis, bundleApks);
                        ZipParameters jp = MergeUtil.newPreferredZipParameters(activity);
                        bundleZip.addFile(metaJson, jp);
                    }
                    PatchAuditLog.record(
                            activity,
                            outApks.getName(),
                            "CONVERTER",
                            "Converted APK (" + apk.getName() + ") to ." + outExt + " bundle",
                            "Package: " + pkgName + "\nSplits created: " + bundleApks.size() + "\nSigned: " + (sw != null));

                    AppExecutors.runOnUiIfAlive(activity, pm::dismiss);
                    logger.close();
                    AppExecutors.runOnUiIfAlive(activity, () -> {
                        Extensions.showMessage(activity,
                                activity.getString(R.string.apk_split_done, outApks.getName(), bundleApks.size()));
                        activity.refreshAllPanes();
                    });
                }
            } catch (OutOfMemoryError oom) {
                AppExecutors.runOnUiIfAlive(activity, pm::dismiss);
                System.gc();
                logger.close();
                AppExecutors.runOnUiIfAlive(activity, () -> Extensions.showMessage(activity, R.string.out_of_memory_operation));
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, pm::dismiss);
                logger.close();
                new ErrorUtil(activity).showError(e);
            } finally {
                deleteDir(workDir);
            }
        });
    }

    private static File buildBundleMetadataFile(
            File workDir,
            String format,
            String pkgName,
            Integer verCode,
            String verName,
            Integer minSdk,
            Integer targetSdk,
            List<String> selectedAbis,
            List<File> bundleApks
    ) throws IOException {
        String safePkg = pkgName != null ? pkgName : "";
        int safeVerCode = verCode != null ? verCode : 0;
        String safeVerName = verName != null ? verName : "1.0";
        if ("xapk".equals(format)) {
            File metaJson = new File(workDir, "manifest.json");
            StringBuilder splitArr = new StringBuilder("[");
            for (int i = 0; i < bundleApks.size(); i++) {
                String fn = bundleApks.get(i).getName();
                String id = "base.apk".equals(fn) ? "base" : fn.replace(".apk", "");
                if (i > 0) splitArr.append(',');
                splitArr.append(String.format(Locale.ROOT, "{\"file\":\"%s\",\"id\":\"%s\"}", fn, id));
            }
            splitArr.append(']');
            String json = String.format(Locale.ROOT,
                    "{\"xapk_version\":2,\"package_name\":\"%s\",\"name\":\"%s\",\"version_code\":\"%d\",\"version_name\":\"%s\",\"min_sdk_version\":\"%d\",\"target_sdk_version\":\"%d\",\"split_apks\":%s}\n",
                    safePkg, safePkg, safeVerCode, safeVerName,
                    minSdk != null ? minSdk : 21, targetSdk != null ? targetSdk : 35, splitArr.toString());
            try (FileOutputStream fos = new FileOutputStream(metaJson)) {
                fos.write(json.getBytes(StandardCharsets.UTF_8));
            }
            return metaJson;
        }
        File metaJson = new File(workDir, "info.json");
        if ("apkm".equals(format)) {
            StringBuilder arches = new StringBuilder("[");
            for (int i = 0; i < selectedAbis.size(); i++) {
                if (i > 0) arches.append(',');
                arches.append('"').append(selectedAbis.get(i)).append('"');
            }
            arches.append(']');
            String json = String.format(Locale.ROOT,
                    "{\"pname\":\"%s\",\"release_versioncode\":%d,\"app_name\":\"%s\",\"arches\":%s,\"apkm_version\":2,\"splits\":%d}\n",
                    safePkg, safeVerCode, safePkg, arches.toString(), bundleApks.size());
            try (FileOutputStream fos = new FileOutputStream(metaJson)) {
                fos.write(json.getBytes(StandardCharsets.UTF_8));
            }
            return metaJson;
        }
        String json = String.format(Locale.ROOT,
                "{\"package\":\"%s\",\"versionCode\":%d,\"splits\":%d}\n",
                safePkg, safeVerCode, bundleApks.size());
        try (FileOutputStream fos = new FileOutputStream(metaJson)) {
            fos.write(json.getBytes(StandardCharsets.UTF_8));
        }
        return metaJson;
    }

    private static byte[] buildSplitManifestBytes(
            String pkgName,
            Integer verCode,
            String verName,
            Integer minSdk,
            Integer targetSdk,
            String splitName
    ) throws IOException {
        AndroidManifestBlock m = new AndroidManifestBlock();
        if (pkgName != null && !pkgName.isEmpty()) m.setPackageName(pkgName);
        if (verCode != null) m.setVersionCode(verCode);
        if (verName != null && !verName.isEmpty()) m.setVersionName(verName);
        if (minSdk != null) m.setMinSdkVersion(minSdk);
        if (targetSdk != null) m.setTargetSdkVersion(targetSdk);
        m.setSplit(splitName, true);
        ResXmlElement app = m.getOrCreateApplicationElement();
        app.getOrCreateAndroidAttribute("hasCode", ATTR_HAS_CODE).setValueAsBoolean(false);
        m.refresh();
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        m.writeBytes(bos);
        return bos.toByteArray();
    }

    private static byte[] readAll(InputStream in) throws IOException {
        try (InputStream is = in; ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
            return baos.toByteArray();
        }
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
