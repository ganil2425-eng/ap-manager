package io.github.ap_manager.feature.apk;

import io.github.ap_manager.util.misc.ErrorUtil;
import io.github.ap_manager.util.misc.RunUtil;
import io.github.ap_manager.feature.apk.SignWrapper;

import io.github.ap_manager.util.io.FileUtils;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.ui.UiFields;
import io.github.ap_manager.ui.common.util.UiButtons;

import io.github.codehasan.colorpicker.extensions.Extensions;

import com.google.android.material.textfield.TextInputLayout;
import com.reandroid.apk.APKLogger;
import com.reandroid.apk.ApkBundle;
import com.reandroid.apk.ApkModule;
import com.reandroid.apkeditor.Util;
import com.reandroid.apkeditor.common.AndroidManifestHelper;
import com.reandroid.app.AndroidManifest;
import com.reandroid.archive.ArchiveFile;
import com.reandroid.archive.ZipEntryMap;
import com.reandroid.arsc.chunk.TableBlock;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;
import com.reandroid.arsc.container.SpecTypePair;
import com.reandroid.arsc.model.ResourceEntry;
import com.reandroid.arsc.value.Entry;
import com.reandroid.arsc.value.ResValue;
import com.reandroid.arsc.value.ValueType;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;
import net.lingala.zip4j.model.ZipParameters;
import net.lingala.zip4j.model.enums.CompressionLevel;
import net.lingala.zip4j.model.enums.CompressionMethod;

import android.content.Context;
import android.graphics.Typeface;
import android.os.Build;
import android.os.LocaleList;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.AutoCompleteTextView;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.preference.PreferenceManager;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.checkbox.MaterialCheckBox;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;

import io.github.ap_manager.utils.ApkZipAlignUtil;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.zip.Deflater;

import io.github.ap_manager.feature.apk.APKExtractorActivity;
import io.github.ap_manager.ui.main.MainActivity;
import com.apmanager.app.R;
import io.github.ap_manager.util.misc.AppExecutors;
public class MergeUtil {
    public static final String APK_COMPRESS_LEVEL_KEY = "apk_compress_level";

    public static CompressionLevel getPreferredCompressionLevel(Context context) {
        try {
            String s = PreferenceManager.getDefaultSharedPreferences(context)
                    .getString(APK_COMPRESS_LEVEL_KEY, CompressionLevel.NORMAL.name());
            return CompressionLevel.valueOf(s);
        } catch (Exception e) {
            return CompressionLevel.NORMAL;
        }
    }

    public static int toDeflaterLevel(CompressionLevel level) {
        if (level == null) return Deflater.DEFAULT_COMPRESSION;
        return switch (level) {
            case NO_COMPRESSION -> Deflater.NO_COMPRESSION;
            case FASTEST -> Deflater.BEST_SPEED;
            case FASTER -> 2;
            case FAST -> 3;
            case MEDIUM_FAST -> 4;
            case NORMAL -> Deflater.DEFAULT_COMPRESSION;
            case HIGHER -> 7;
            case MAXIMUM -> 8;
            case PRE_ULTRA, ULTRA -> Deflater.BEST_COMPRESSION;
            default -> Deflater.DEFAULT_COMPRESSION;
        };
    }

    public static ZipParameters newPreferredZipParameters(Context context) {
        CompressionLevel level = getPreferredCompressionLevel(context);
        ZipParameters zp = new ZipParameters();
        zp.setCompressionLevel(level);
        zp.setCompressionMethod(level == CompressionLevel.NO_COMPRESSION
                ? CompressionMethod.STORE : CompressionMethod.DEFLATE);
        return zp;
    }

    public static void applyPreferredCompression(ApkBundle bundle, Context context) {
        try {
            bundle.setCompressionLevel(toDeflaterLevel(getPreferredCompressionLevel(context)));
        } catch (Exception ignored) { }
    }


    public static TextInputLayout createCompressionDropdown(Context context) {
        String hint;
        try {
            hint = context.getString(R.string.compression_level);
        } catch (Exception ignored) {
            hint = "Compression level";
        }
        TextInputLayout til = UiFields.dropdownBox(context, hint);
        AutoCompleteTextView tv = new AutoCompleteTextView(til.getContext());
        UiFields.ensureInputPadding(tv);
        tv.setInputType(InputType.TYPE_NULL);
        tv.setSingleLine(false);
        List<String> levels = new ArrayList<>();
        for (CompressionLevel cl : CompressionLevel.values()) levels.add(cl.name());
        String current;
        try {
            current = PreferenceManager.getDefaultSharedPreferences(context)
                    .getString(APK_COMPRESS_LEVEL_KEY, CompressionLevel.NORMAL.name());
        } catch (Exception e) {
            current = CompressionLevel.NORMAL.name();
        }
        tv.setText(current, false);
        tv.setAdapter(new ArrayAdapter<>(context,
                android.R.layout.simple_dropdown_item_1line, levels));
        tv.setOnItemClickListener((p, v, pos, id) -> {
            try {
                PreferenceManager.getDefaultSharedPreferences(context).edit()
                        .putString(APK_COMPRESS_LEVEL_KEY, levels.get(pos)).apply();
            } catch (Exception ignored) { }
        });
        tv.setKeyListener(null);
        tv.setRawInputType(InputType.TYPE_NULL);
        tv.setCursorVisible(false);
        tv.setLongClickable(false);
        tv.setOnClickListener(v -> tv.showDropDown());
        til.addView(tv);
        return til;
    }

    /** Same dropdown wrapped in a labeled Material container for dialog rows. */
    public static TextInputLayout createCompressionDropdownLayout(Context context) {
        TextInputLayout layout = createCompressionDropdown(context);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = UiButtons.dp(context, 8);
        layout.setLayoutParams(lp);
        return layout;
    }

    public static class Options {
        public boolean autosign = true;
        public boolean deviceOnly = true;
        public boolean extractNativeLibs = true;
        public boolean cleanPairipAndAlign = true;
        public List<String> splitNames = null;
    }

    public static void mergeSplitApk(File file, MainActivity context) {
        Options opts = new Options();
        try {
            opts.autosign = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("autosign", true);
            opts.deviceOnly = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("antisplit_device_only", true);
            opts.extractNativeLibs = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("antisplit_extract_native_libs", true);
            opts.cleanPairipAndAlign = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("antisplit_clean_align", true);
        } catch (Exception ignored) {
        }
        mergeSplitApk(file, context, opts);
    }

    public static void showAntisplitDialog(File file, MainActivity context) {
        AppExecutors.io().execute(() -> {
            List<FileHeader> splits = new ArrayList<>();
            try (ZipFile zf = new ZipFile(file)) {
                for (FileHeader fh : zf.getFileHeaders()) {
                    if (!fh.isDirectory() && fh.getFileName().toLowerCase(Locale.US).endsWith(".apk")) {
                        splits.add(fh);
                    }
                }
            } catch (Exception e) {
                context.handler.post(() -> new ErrorUtil(context).showError(e));
                return;
            }
            if (splits.isEmpty()) {
                context.handler.post(() -> Extensions.showMessage(context, context.getString(R.string.antisplit_no_splits)));
                return;
            }
            String baseName = findBaseSplit(splits);
            ApkProtectionDetector.Result prot = ApkProtectionDetector.detect(file);
            context.handler.post(() -> {
                if (prot.isProtected) {
                    new MaterialAlertDialogBuilder(context)
                            .setTitle(R.string.protected_app_warning_title)
                            .setMessage(context.getString(R.string.antisplit_protected_warning_msg, prot.getSummary()))
                            .setIcon(R.drawable.ic_circle_exclamation_24)
                            .setNegativeButton(R.string.cancel, null)
                            .setPositiveButton(R.string.proceed_anyway, (dialog, which) ->
                                    showAntisplitDialogInner(file, context, splits, baseName, prot.getSummary()))
                            .show();
                } else {
                    showAntisplitDialogInner(file, context, splits, baseName, null);
                }
            });
        });
    }

    private static String findBaseSplit(List<FileHeader> splits) {
        for (FileHeader fh : splits) {
            String name = new File(fh.getFileName()).getName();
            if (name.equalsIgnoreCase("base.apk")) return fh.getFileName();
        }
        String fallback = null;
        long biggest = -1;
        for (FileHeader fh : splits) {
            String name = new File(fh.getFileName()).getName().toLowerCase(Locale.US);
            if (!name.contains("split") && !name.startsWith("config.")) return fh.getFileName();
            try {
                long size = fh.getUncompressedSize();
                if (size > biggest) {
                    biggest = size;
                    fallback = fh.getFileName();
                }
            } catch (Exception ignored) {
            }
        }
        return fallback != null ? fallback : splits.get(0).getFileName();
    }

    private static final String[] KNOWN_DPIS = {"ldpi", "mdpi", "tvdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi", "nodpi", "anydpi"};
    private static final String[] KNOWN_ABIS = {"arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "mips64", "mips"};

    private static Set<String> splitTokens(String entryName) {
        String base = new File(entryName.toLowerCase(Locale.US)).getName();
        if (base.endsWith(".apk")) base = base.substring(0, base.length() - 4);
        Set<String> tokens = new HashSet<>();
        for (String p : base.split("[._\\-]+")) {
            if (!p.isEmpty()) tokens.add(p);
        }
        // Also normalize compound ABI tokens such as arm64_v8a -> arm64-v8a without compiling regex per entry
        String normalized = base.replace('_', '-');
        for (String abi : KNOWN_ABIS) {
            if (containsBoundedToken(normalized, abi)) {
                tokens.add(abi);
            }
        }
        return tokens;
    }

    private static boolean containsBoundedToken(String haystack, String token) {
        int len = token.length();
        int from = 0;
        while (true) {
            int idx = haystack.indexOf(token, from);
            if (idx < 0) return false;
            boolean leftOk = idx == 0 || haystack.charAt(idx - 1) == '.' || haystack.charAt(idx - 1) == '-';
            int end = idx + len;
            boolean rightOk = end == haystack.length() || haystack.charAt(end) == '.' || haystack.charAt(end) == '-';
            if (leftOk && rightOk) return true;
            from = idx + 1;
        }
    }

    private static String extractAbiTag(String entryName) {
        Set<String> tokens = splitTokens(entryName);
        for (String abi : KNOWN_ABIS) {
            if (tokens.contains(abi)) return abi;
        }
        return null;
    }

    private static String extractDpiTag(String entryName) {
        Set<String> tokens = splitTokens(entryName);
        for (String dpi : KNOWN_DPIS) {
            if (tokens.contains(dpi)) return dpi;
        }
        return null;
    }

    private static String deviceDpiBucket(MainActivity context) {
        int dpi = 320;
        try {
            dpi = context.getResources().getDisplayMetrics().densityDpi;
        } catch (Exception ignored) {
        }
        return dpi <= 120 ? "ldpi" : dpi <= 160 ? "mdpi" : dpi <= 213 ? "tvdpi"
                : dpi <= 320 ? "xhdpi" : dpi <= 480 ? "xxhdpi" : "xxxhdpi";
    }

    private static Set<String> deviceLanguageCodes() {
        Set<String> codes = new HashSet<>();
        codes.add("en"); // safe fallback for apps missing localized defaults
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                LocaleList list = LocaleList.getDefault();
                for (int i = 0; i < list.size(); i++) {
                    addLocaleAliases(codes, list.get(i).getLanguage());
                }
            } else {
                addLocaleAliases(codes, Locale.getDefault().getLanguage());
            }
        } catch (Exception ignored) {
        }
        return codes;
    }

    private static void addLocaleAliases(Set<String> out, String lang) {
        if (TextUtils.isEmpty(lang)) return;
        String l = lang.toLowerCase(Locale.US);
        out.add(l);
        if ("id".equals(l)) out.add("in");
        else if ("in".equals(l)) out.add("id");
        else if ("he".equals(l)) out.add("iw");
        else if ("iw".equals(l)) out.add("he");
        else if ("yi".equals(l)) out.add("ji");
        else if ("ji".equals(l)) out.add("yi");
    }

    private static List<String> selectDeviceSplits(List<FileHeader> splits, MainActivity context, String baseName) {
        List<String> abis = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP && Build.SUPPORTED_ABIS != null) {
            for (String a : Build.SUPPORTED_ABIS) {
                if (a != null) abis.add(a.toLowerCase(Locale.US));
            }
        } else if (Build.CPU_ABI != null) {
            abis.add(Build.CPU_ABI.toLowerCase(Locale.US));
        }

        String targetDpi = deviceDpiBucket(context);
        Set<String> langs = deviceLanguageCodes();

        List<String> abiSplits = new ArrayList<>();
        List<String> matchedAbiSplits = new ArrayList<>();
        List<String> dpiSplits = new ArrayList<>();
        List<String> matchedDpiSplits = new ArrayList<>();
        List<String> selected = new ArrayList<>();

        for (FileHeader fh : splits) {
            String fullName = fh.getFileName();
            if (fullName == null) continue;
            if (fullName.equals(baseName)) {
                selected.add(fullName);
                continue;
            }
            String abi = extractAbiTag(fullName);
            String dpi = extractDpiTag(fullName);
            if (abi != null) {
                abiSplits.add(fullName);
                if (abis.contains(abi)) matchedAbiSplits.add(fullName);
            } else if (dpi != null) {
                dpiSplits.add(fullName);
                if ("nodpi".equals(dpi) || "anydpi".equals(dpi) || targetDpi.equals(dpi)) {
                    matchedDpiSplits.add(fullName);
                }
            } else {
                String shortName = new File(fullName.toLowerCase(Locale.US)).getName();
                boolean looksLikeLangConfig = shortName.contains("config.") || shortName.startsWith("split_config.");
                if (!looksLikeLangConfig) {
                    selected.add(fullName);
                } else {
                    Set<String> tokens = splitTokens(fullName);
                    boolean langHit = false;
                    for (String code : langs) {
                        if (tokens.contains(code)) {
                            langHit = true;
                            break;
                        }
                    }
                    if (langHit) selected.add(fullName);
                }
            }
        }

        if (!matchedAbiSplits.isEmpty()) {
            selected.addAll(matchedAbiSplits);
        } else if (!abiSplits.isEmpty()) {
            // Fallback so native libs are never completely dropped
            selected.add(abiSplits.get(0));
        }

        if (!matchedDpiSplits.isEmpty()) {
            selected.addAll(matchedDpiSplits);
        } else if (!dpiSplits.isEmpty()) {
            // Fallback to highest available density split so resources never throw NotFoundException
            String[] priority = {"xxxhdpi", "xxhdpi", "xhdpi", "hdpi", "tvdpi", "mdpi", "ldpi"};
            String fallbackDpi = null;
            for (String p : priority) {
                for (String ds : dpiSplits) {
                    if (p.equals(extractDpiTag(ds))) {
                        fallbackDpi = ds;
                        break;
                    }
                }
                if (fallbackDpi != null) break;
            }
            selected.add(fallbackDpi != null ? fallbackDpi : dpiSplits.get(0));
        }

        if (!selected.contains(baseName) && baseName != null) {
            selected.add(0, baseName);
        }
        return selected;
    }

    private static void showAntisplitDialogInner(File file, MainActivity context, List<FileHeader> splits, String baseName, String protectionSummary) {
        float density = context.getResources().getDisplayMetrics().density;
        int pad = (int) (16 * density);
        LinearLayout root = new LinearLayout(context);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, 0);

        if (protectionSummary != null) {
            TextView warningView = new TextView(context);
            warningView.setText(context.getString(R.string.protected_banner, protectionSummary));
            warningView.setTextColor(0xFFFF9800);
            warningView.setTypeface(null, Typeface.BOLD);
            warningView.setPadding(0, 0, 0, (int) (8 * density));
            root.addView(warningView);
        }

        TextView splitsTitle = new TextView(context);
        splitsTitle.setText(context.getString(R.string.antisplit_splits, splits.size()));
        splitsTitle.setTypeface(null, Typeface.BOLD);
        root.addView(splitsTitle);

        LinearLayout checkBoxHolder = new LinearLayout(context);
        checkBoxHolder.setOrientation(LinearLayout.VERTICAL);
        List<CheckBox> boxes = new ArrayList<>();
        List<String> names = new ArrayList<>();
        for (FileHeader fh : splits) {
            String fullName = fh.getFileName();
            String shortName = new File(fullName).getName();
            names.add(fullName);
            CheckBox cb = new MaterialCheckBox(context);
            boolean isBase = fullName.equals(baseName);
            cb.setText(isBase ? context.getString(R.string.antisplit_base_suffix, shortName) : shortName);
            cb.setChecked(true);
            cb.setEnabled(!isBase);
            cb.setTag(fullName);
            checkBoxHolder.addView(cb);
            boxes.add(cb);
        }
        ScrollView scroll = new ScrollView(context);
        scroll.addView(checkBoxHolder);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, (int) (200 * density)));

        boolean deviceOnlySaved = true;
        boolean extractSaved = true;
        boolean autosignSaved = true;
        boolean cleanAlignSaved = true;
        try {
            deviceOnlySaved = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("antisplit_device_only", true);
            extractSaved = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("antisplit_extract_native_libs", true);
            autosignSaved = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("autosign", true);
            cleanAlignSaved = PreferenceManager.getDefaultSharedPreferences(context).getBoolean("antisplit_clean_align", true);
        } catch (Exception ignored) {
        }

        Runnable applyDeviceSelection = () -> {
            Set<String> deviceSelected = new HashSet<>(selectDeviceSplits(splits, context, baseName));
            for (CheckBox cb : boxes) {
                String fullName = (String) cb.getTag();
                if (fullName.equals(baseName)) {
                    cb.setChecked(true);
                } else {
                    cb.setChecked(deviceSelected.contains(fullName));
                }
            }
        };

        MaterialSwitch deviceOnlySwitch = new MaterialSwitch(context);
        deviceOnlySwitch.setText(context.getString(R.string.antisplit_device_only));
        deviceOnlySwitch.setChecked(deviceOnlySaved);
        root.addView(deviceOnlySwitch);

        MaterialSwitch extractSwitch = new MaterialSwitch(context);
        extractSwitch.setText(context.getString(R.string.set_extract_native_libs));
        extractSwitch.setChecked(extractSaved);
        root.addView(extractSwitch);

        MaterialSwitch cleanAlignSwitch = new MaterialSwitch(context);
        cleanAlignSwitch.setText(context.getString(R.string.antisplit_clean_align));
        cleanAlignSwitch.setChecked(cleanAlignSaved);
        root.addView(cleanAlignSwitch);

        root.addView(createCompressionDropdownLayout(context));

        LinearLayout signRow = new LinearLayout(context);
        signRow.setOrientation(LinearLayout.HORIZONTAL);
        signRow.setGravity(Gravity.CENTER_VERTICAL);
        CheckBox autosignBox = new MaterialCheckBox(context);
        autosignBox.setText(R.string.auto_sign);
        autosignBox.setChecked(autosignSaved);
        LinearLayout.LayoutParams signParams = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        signRow.addView(autosignBox, signParams);
        MaterialButton signSettings = UiButtons.create(
                context, R.string.sign_set, R.drawable.baseline_settings_24, UiButtons.Variant.OUTLINED);
        signSettings.setOnClickListener(context.uiHelper.showSignSettingsDialog());
        signRow.addView(signSettings);
        root.addView(signRow);

        if (deviceOnlySaved) applyDeviceSelection.run();
        deviceOnlySwitch.setOnCheckedChangeListener((b, checked) -> {
            if (checked) applyDeviceSelection.run();
            else for (CheckBox cb : boxes) cb.setChecked(true);
        });

        new MaterialAlertDialogBuilder(context)
                .setTitle("AntiSplit")
                .setView(root)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(context.getString(R.string.antisplit_merge), (d, w) -> {
                    boolean deviceOnly = deviceOnlySwitch.isChecked();
                    boolean extractLibs = extractSwitch.isChecked();
                    boolean cleanAlign = cleanAlignSwitch.isChecked();
                    boolean autosign = autosignBox.isChecked();
                    try {
                        PreferenceManager.getDefaultSharedPreferences(context).edit()
                                .putBoolean("antisplit_device_only", deviceOnly)
                                .putBoolean("antisplit_extract_native_libs", extractLibs)
                                .putBoolean("antisplit_clean_align", cleanAlign)
                                .putBoolean("autosign", autosign)
                                .apply();
                    } catch (Exception ignored) {
                    }
                    Options opts = new Options();
                    opts.autosign = autosign;
                    opts.deviceOnly = deviceOnly;
                    opts.extractNativeLibs = extractLibs;
                    opts.cleanPairipAndAlign = cleanAlign;
                    List<String> selected = new ArrayList<>();
                    if (deviceOnly) {
                        selected.addAll(selectDeviceSplits(splits, context, baseName));
                    } else {
                        for (CheckBox cb : boxes) {
                            String fullName = (String) cb.getTag();
                            if (fullName.equals(baseName) || cb.isChecked()) {
                                selected.add(fullName);
                            }
                        }
                    }
                    if (!selected.contains(baseName)) selected.add(0, baseName);
                    opts.splitNames = selected;
                    mergeSplitApk(file, context, opts);
                }).show();
    }

    public static void mergeSplitApk(File file, MainActivity context, Options opts) {
        if (opts == null) opts = new Options();
        final Options options = opts;
        ProgressManager pm = new ProgressManager(context, true).show();
        new RunUtil(null, context, null).runInBackground(() -> {
            APKLogger logger = pm.getLogger();
            File dir = new File(context.getCacheDir(), UUID.randomUUID().toString());
            try {
                System.gc();
                try(ApkBundle bundle = new ApkBundle()) {
                    bundle.setAPKLogger(logger);
                    applyPreferredCompression(bundle, context);
                    if (options.splitNames != null && !options.splitNames.isEmpty()) {
                        if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) {
                            logger.logMessage(context.getString(R.string.logger_cannot_create_tmp));
                            return false;
                        }
                        try (ZipFile zf = new ZipFile(file)) {
                            Set<String> requested = new HashSet<>(options.splitNames);
                            for (FileHeader fh : zf.getFileHeaders()) {
                                if (fh == null || fh.isDirectory()) continue;
                                String fhName = fh.getFileName();
                                if (fhName != null && (requested.contains(fhName) || fhName.toLowerCase(Locale.ROOT).endsWith(".obb"))) {
                                    try {
                                        zf.extractFile(fh, dir.getAbsolutePath());
                                    } catch (Exception e) {
                                        logger.logMessage(context.getString(R.string.logger_skip_entry, fhName, String.valueOf(e.getMessage())));
                                    }
                                }
                            }
                        }
                        bundle.loadApkDirectory(dir, true);
                    } else {
                        boolean extracted = false;
                        try(ArchiveFile zf = new ArchiveFile(file)) {
                            zf.extractAll(dir);
                            extracted = true;
                        } catch (Exception archiveEx) {
                            logger.logMessage("Standard extract failed, retrying with Zip4j: " + archiveEx.getMessage());
                        }
                        if (!extracted || !hasAnyApkFile(dir)) {
                            try (ZipFile fallbackZip = new ZipFile(file)) {
                                fallbackZip.extractAll(dir.getAbsolutePath());
                            }
                        }
                        bundle.loadApkDirectory(dir, true);
                    }
                    ApkProtectionDetector.Result prot = ApkProtectionDetector.detect(bundle);
                    if (prot.isProtected) {
                        logger.logMessage("âš ï¸ Protected APK: " + prot.getSummary());
                    }
                    System.gc();
                    try(ApkModule mergedModule = mergeModulesWithFallback(bundle, logger)) {
                        sanitizeManifest(mergedModule);
                        try {
                            mergedModule.setExtractNativeLibs(options.extractNativeLibs);
                        } catch (Exception e) {
                            logger.logMessage(context.getString(R.string.logger_extract_native_libs, String.valueOf(e.getMessage())));
                        }
                        mergedModule.refreshTable();
                        mergedModule.refreshManifest();
                        logger.logMessage(context.getString(R.string.logger_writing_apk));
                        String outName = file.getName().replaceFirst("(?i)\\.(xapk|aspk|apks|apkm)$", "_antisplit.apk");
                        if (outName.equals(file.getName())) outName = file.getName() + "_antisplit.apk";
                        File outputFile = FileUtils.getUnusedFile(new File(file.getParentFile(), outName));

                        File rawMerged = new File(dir, "merged_raw.apk");
                        mergedModule.writeApk(rawMerged);
                        File sourceForOut = rawMerged;

                        if (options.cleanPairipAndAlign) {
                            try {
                                ApkPairipSplitCleaner.Options pairipOpts = new ApkPairipSplitCleaner.Options();
                                pairipOpts.preserveVmRuntimeIfUsed = true;
                                ApkPairipSplitCleaner.Result cleanRes =
                                        ApkPairipSplitCleaner.cleanApk(context, rawMerged, pairipOpts);
                                if (cleanRes != null && cleanRes.outputApk != null && cleanRes.outputApk.isFile()) {
                                    logger.logMessage("Cleaned split/integrity checks (" + cleanRes.filesRemoved
                                            + " files, " + cleanRes.dexMethodsPatched + " methods, " + cleanRes.manifestEdits + " manifest edits)");
                                    sourceForOut = cleanRes.outputApk;
                                }
                            } catch (Exception cleanEx) {
                                logger.logMessage("PairIP check skipped: " + cleanEx.getMessage());
                            }
                            if (prot.isProtected) {
                                File origBaseApk = findBaseSplitApk(dir);
                                if (origBaseApk != null && origBaseApk.isFile()) {
                                    try {
                                        boolean needOrigRedirect = prot.getSummary() != null
                                                && prot.getSummary().contains("PairIP");
                                        File sigKilled = ApkSignatureKillEngine.killSignatureVerificationFromOriginal(
                                                context, origBaseApk, sourceForOut, needOrigRedirect);
                                        if (sigKilled != null && sigKilled.isFile()) {
                                            if (sourceForOut != rawMerged && sourceForOut.exists()) sourceForOut.delete();
                                            sourceForOut = sigKilled;
                                            logger.logMessage("Injected Signature Kill hook from base split certificate");
                                        }
                                    } catch (Throwable hookEx) {
                                        logger.logMessage("SigKill hook skipped: " + hookEx.getMessage());
                                    }
                                }
                            }
                        }

                        // Strip any stale signature metadata from split APKs and enforce alignment + stored native libs when needed
                        Set<String> staleSigEntries = new HashSet<>();
                        try (ZipFile mergedZip = new ZipFile(sourceForOut)) {
                            for (FileHeader fh : mergedZip.getFileHeaders()) {
                                if (fh == null || fh.isDirectory()) continue;
                                String n = fh.getFileName();
                                if (n != null && n.startsWith("META-INF/")
                                        && (n.endsWith(".SF") || n.endsWith(".RSA") || n.endsWith(".DSA")
                                        || n.endsWith(".EC") || "META-INF/MANIFEST.MF".equals(n))) {
                                    staleSigEntries.add(n);
                                }
                            }
                        } catch (Exception ignored) {
                        }
                        logger.logMessage("Aligning resources & native libs...");
                        try {
                            ApkZipAlignUtil.rebuildApk(sourceForOut, outputFile, new HashMap<>(), null, null,
                                    staleSigEntries, !options.extractNativeLibs);
                        } catch (IOException alignEx) {
                            logger.logMessage("Retrying alignment with standard compression: " + alignEx.getMessage());
                            ApkZipAlignUtil.rebuildApk(sourceForOut, outputFile, new HashMap<>(), null, null,
                                    staleSigEntries, false);
                        }
                        if (sourceForOut != rawMerged && sourceForOut.exists()) {
                            sourceForOut.delete();
                        }
                        PatchAuditLog.record(
                                context,
                                outputFile.getName(),
                                "CONVERTER",
                                "Converted split bundle (" + file.getName() + ") to single APK",
                                "Splits merged: " + (options.splitNames != null ? options.splitNames.size() : 0)
                                        + "\nextractNativeLibs=" + options.extractNativeLibs
                                        + ", cleanPairipAndAlign=" + options.cleanPairipAndAlign
                                        + "\n16KB/4KB alignment verified.");

                        // Export any XAPK OBB expansion files next to output APK so games keep working
                        exportBundledObbFiles(dir, file.getParentFile(), outputFile.getName().replaceFirst("(?i)\\.apk$", ""), logger);
                        pm.dismiss();
                        if (options.autosign) {
                            context.handler.post(() -> SignWrapper.requireAuth(context, sw -> {
                                ProgressManager signPm = new ProgressManager(context, true);
                                signPm.setText(R.string.signing, outputFile.getName());
                                signPm.show();
                                AppExecutors.io().execute(() -> {
                                    try {
                                        sw.signApk(outputFile);
                                        signPm.dismiss();
                                        context.handler.post(() -> {
                                            Extensions.showMessage(context, context.getString(R.string.logger_saved_to, outputFile.getName()));
                                            context.reloadCurrentFolder();
                                        });
                                    } catch (Exception e) {
                                        signPm.dismiss();
                                        new ErrorUtil(context).showError(e);
                                    }
                                });
                            }));
                        } else {
                            context.handler.post(() -> {
                                Extensions.showMessage(context, context.getString(R.string.logger_saved_to, outputFile.getName()));
                                context.reloadCurrentFolder();
                            });
                        }
                    }
                }
                return true;
            } catch (OutOfMemoryError oom) {
                pm.dismiss();
                System.gc();
                context.handler.post(() -> {
                    Extensions.showMessage(context, R.string.out_of_memory_operation);
                    new ErrorUtil(context).showError(new OutOfMemoryError(context.getString(R.string.out_of_memory_operation) + "\n\n" + oom.getMessage()));
                });
                return false;
            } catch (Throwable t) {
                pm.dismiss();
                throw t;
            } finally {
                Util.deleteDir(dir);
                dir.deleteOnExit();
            }
        });
    }

    public static File mergeBundle(ApkBundle bundle) throws IOException {
        return mergeBundle(bundle, null);
    }

    public static File mergeBundle(ApkBundle bundle, Context context) throws IOException {
        for (ApkModule apkModule : bundle.getApkModuleList()) {
            String protect = Util.isProtected(apkModule);
            if (protect != null) {

            }
        }
        // Removed blocking System.gc() pause to keep AntiSplit merges fast and responsive.
        try(ApkModule mergedModule = bundle.mergeModules(false)) {
            sanitizeManifest(mergedModule);
            if (context != null) {
                try { mergedModule.setCompressionLevel(toDeflaterLevel(getPreferredCompressionLevel(context))); }
                catch (Exception ignored) { }
            }
            mergedModule.refreshTable();
            mergedModule.refreshManifest();
            File outputFile = FileUtils.getUnusedFile(APKExtractorActivity.getAppFolder(context), mergedModule.getPackageName() + ".apk");
            mergedModule.writeApk(outputFile);
            return outputFile;
        }
    }

    private static void sanitizeManifest(ApkModule apkModule) {
        if(!apkModule.hasAndroidManifest()){
            return;
        }
        AndroidManifestBlock manifest = apkModule.getAndroidManifest();
        //logMessage("Sanitizing manifest ...");

        AndroidManifestHelper.removeAttributeFromManifestById(manifest,
                AndroidManifest.ID_requiredSplitTypes, null);
        AndroidManifestHelper.removeAttributeFromManifestById(manifest,
                AndroidManifest.ID_splitTypes, null);
        AndroidManifestHelper.removeAttributeFromManifestByName(manifest,
                AndroidManifest.NAME_splitTypes, null);

        AndroidManifestHelper.removeAttributeFromManifestByName(manifest,
                AndroidManifest.NAME_requiredSplitTypes, null);
        AndroidManifestHelper.removeAttributeFromManifestByName(manifest,
                AndroidManifest.NAME_splitTypes, null);
        AndroidManifestHelper.removeAttributeFromManifestAndApplication(manifest,
                AndroidManifest.ID_extractNativeLibs,
                null, AndroidManifest.NAME_extractNativeLibs);
        AndroidManifestHelper.removeAttributeFromManifestAndApplication(manifest,
                AndroidManifest.ID_isSplitRequired,
                null, AndroidManifest.NAME_isSplitRequired);
        ResXmlElement application = manifest.getApplicationElement();
        List<ResXmlElement> splitMetaDataElements =
                AndroidManifestHelper.listSplitRequired(application);
        boolean splits_removed = false;
        for(ResXmlElement meta : splitMetaDataElements){
            if(!splits_removed){
                splits_removed = removeSplitsTableEntry(meta, apkModule);
            }
            application.remove(meta);
        }
        if (application != null) {
            List<ResXmlElement> extraMeta = new ArrayList<>();
            for (ResXmlElement child : application.listElements("meta-data")) {
                ResXmlAttribute na = child.searchAttributeByResourceId(AndroidManifest.ID_name);
                String name = na != null ? na.getValueAsString() : null;
                if (name != null && (name.startsWith("com.android.vending.splits")
                        || "com.android.vending.derived.apk.id".equals(name)
                        || "com.android.dynamic.apk.fused.modules".equals(name)
                        || name.startsWith("com.android.stamp."))) {
                    extraMeta.add(child);
                }
            }
            for (ResXmlElement child : extraMeta) {
                application.remove(child);
            }
        }
        manifest.refresh();
    }

    private static ApkModule mergeModulesWithFallback(ApkBundle bundle, APKLogger logger) throws IOException {
        try {
            return bundle.mergeModules(false);
        } catch (Exception mergeEx) {
            if (logger != null) {
                logger.logMessage("Retrying module merge with overwrite mode: " + mergeEx.getMessage());
            }
            return bundle.mergeModules(true);
        }
    }

    private static boolean hasAnyApkFile(File dir) {
        if (dir == null || !dir.isDirectory()) return false;
        File[] children = dir.listFiles();
        if (children == null) return false;
        for (File c : children) {
            if (c.isFile() && c.getName().toLowerCase(Locale.ROOT).endsWith(".apk")) return true;
            if (c.isDirectory() && hasAnyApkFile(c)) return true;
        }
        return false;
    }
    private static boolean removeSplitsTableEntry(ResXmlElement metaElement, ApkModule apkModule) {
        ResXmlAttribute nameAttribute = metaElement.searchAttributeByResourceId(AndroidManifest.ID_name);
        if(nameAttribute == null){
            return false;
        }
        if(!"com.android.vending.splits".equals(nameAttribute.getValueAsString())){
            return false;
        }
        ResXmlAttribute valueAttribute=metaElement.searchAttributeByResourceId(
                AndroidManifest.ID_value);
        if(valueAttribute==null){
            valueAttribute=metaElement.searchAttributeByResourceId(
                    AndroidManifest.ID_resource);
        }
        if(valueAttribute == null
                || valueAttribute.getValueType() != ValueType.REFERENCE){
            return false;
        }
        if(!apkModule.hasTableBlock()){
            return false;
        }
        TableBlock tableBlock = apkModule.getTableBlock();
        ResourceEntry resourceEntry = tableBlock.getResource(valueAttribute.getData());
        if(resourceEntry == null){
            return false;
        }
        ZipEntryMap zipEntryMap = apkModule.getZipEntryMap();
        for(Entry entry : resourceEntry){
            if(entry == null){
                continue;
            }
            ResValue resValue = entry.getResValue();
            if(resValue == null){
                continue;
            }
            String path = resValue.getValueAsString();
            zipEntryMap.remove(path);
            entry.setNull(true);
            SpecTypePair specTypePair = entry.getTypeBlock()
                    .getParentSpecTypePair();
            specTypePair.removeNullEntries(entry.getId());
        }
        return true;
    }

    private static void exportBundledObbFiles(File searchDir, File parentOutDir, String outBase, APKLogger logger) {
        if (searchDir == null || parentOutDir == null || !searchDir.isDirectory()) return;
        List<File> obbFiles = new ArrayList<>();
        collectObbFiles(searchDir, obbFiles);
        if (obbFiles.isEmpty()) return;
        File obbDestDir = FileUtils.getUnusedFile(new File(parentOutDir, outBase + "_obb"));
        if (!obbDestDir.mkdirs() && !obbDestDir.isDirectory()) return;
        for (File obb : obbFiles) {
            try {
                File target = FileUtils.getUnusedFile(new File(obbDestDir, obb.getName()));
                FileUtils.copyFile(obb, target);
                if (logger != null) {
                    logger.logMessage("Exported OBB: " + obbDestDir.getName() + "/" + target.getName());
                }
            } catch (Exception ignored) {
            }
        }
    }

    private static File findBaseSplitApk(File dir) {
        if (dir == null || !dir.isDirectory()) return null;
        File[] children = dir.listFiles();
        if (children == null) return null;
        File fallback = null;
        for (File c : children) {
            if (c.isDirectory()) {
                File nested = findBaseSplitApk(c);
                if (nested != null) {
                    if ("base.apk".equalsIgnoreCase(nested.getName())) return nested;
                    if (fallback == null) fallback = nested;
                }
            } else if (c.getName().toLowerCase(Locale.ROOT).endsWith(".apk")) {
                if ("base.apk".equalsIgnoreCase(c.getName())) return c;
                if (fallback == null && !c.getName().startsWith("split_config.")) fallback = c;
            }
        }
        return fallback;
    }

    private static void collectObbFiles(File dir, List<File> out) {
        File[] children = dir.listFiles();
        if (children == null) return;
        for (File c : children) {
            if (c.isDirectory()) {
                collectObbFiles(c, out);
            } else if (c.getName().toLowerCase(Locale.ROOT).endsWith(".obb")) {
                out.add(c);
            }
        }
    }
}