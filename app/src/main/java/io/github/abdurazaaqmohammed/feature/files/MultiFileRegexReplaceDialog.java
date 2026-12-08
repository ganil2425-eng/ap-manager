package io.github.abdurazaaqmohammed.feature.files;

import android.graphics.Typeface;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.checkbox.MaterialCheckBox;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.abdurazaaqmohammed.MPManager.R;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Batch multi-file text & regex Find-and-Replace across the active pane directory
 * with dry-run match counting before modifying any file.
 */
public final class MultiFileRegexReplaceDialog {

    private static final long MAX_FILE_BYTES = 4L * 1024L * 1024L;

    private MultiFileRegexReplaceDialog() {
    }

    public static void show(MainActivity activity) {
        if (activity == null) return;
        File dir = activity.lastPaneSelected == 1 ? activity.pane1Folder : activity.pane2Folder;
        if (dir == null || !dir.isDirectory()) {
            Extensions.showMessage(activity, R.string.folder_not_writable);
            return;
        }

        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(16 * d);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, 0);

        TextView tvDir = new TextView(activity);
        tvDir.setText(dir.getAbsolutePath());
        tvDir.setTextSize(12f);
        tvDir.setTypeface(Typeface.MONOSPACE);
        tvDir.setPadding(0, 0, 0, Math.round(6 * d));
        root.addView(tvDir);

        EditText etFind = new EditText(activity);
        etFind.setHint(R.string.batch_find_hint);
        etFind.setTypeface(Typeface.MONOSPACE);
        root.addView(etFind);

        EditText etReplace = new EditText(activity);
        etReplace.setHint(R.string.batch_replace_hint);
        etReplace.setTypeface(Typeface.MONOSPACE);
        root.addView(etReplace);

        EditText etExts = new EditText(activity);
        etExts.setHint(R.string.batch_exts_hint);
        etExts.setText(".xml,.smali,.java,.kt,.json,.txt,.pro,.c,.cpp,.h");
        root.addView(etExts);

        CheckBox cbRegex = new MaterialCheckBox(activity);
        cbRegex.setText(R.string.use_regex);
        root.addView(cbRegex);

        CheckBox cbIgnoreCase = new MaterialCheckBox(activity);
        cbIgnoreCase.setText(R.string.ignore_case);
        root.addView(cbIgnoreCase);

        CheckBox cbRecursive = new MaterialCheckBox(activity);
        cbRecursive.setText(R.string.include_subfolders);
        cbRecursive.setChecked(true);
        root.addView(cbRecursive);

        ScrollView sv = new ScrollView(activity);
        sv.addView(root);

        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.batch_find_replace)
                .setView(sv)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.preview, (dlg, w) -> {
                    String find = etFind.getText().toString();
                    String rep = etReplace.getText().toString();
                    String extsRaw = etExts.getText().toString();
                    if (find.isEmpty()) {
                        Extensions.showMessage(activity, R.string.regex_enter_pattern);
                        return;
                    }
                    boolean useRegex = cbRegex.isChecked();
                    boolean ignoreCase = cbIgnoreCase.isChecked();
                    boolean recursive = cbRecursive.isChecked();
                    previewAndConfirm(activity, dir, find, rep, extsRaw, useRegex, ignoreCase, recursive);
                })
                .show();
    }

    private static void previewAndConfirm(
            MainActivity activity,
            File rootDir,
            String find,
            String replacement,
            String extsRaw,
            boolean useRegex,
            boolean ignoreCase,
            boolean recursive
    ) {
        final Pattern pattern;
        try {
            int flags = ignoreCase ? (Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE) : 0;
            pattern = Pattern.compile(useRegex ? find : Pattern.quote(find), flags);
        } catch (Exception e) {
            Extensions.showMessage(activity, "Invalid regex: " + e.getMessage());
            return;
        }

        Set<String> allowedExts = parseExtensions(extsRaw);
        ProgressManager pm = new ProgressManager(activity, true).show();
        AppExecutors.io().execute(() -> {
            List<File> matchedFiles = new ArrayList<>();
            int totalHits = 0;
            List<File> candidates = new ArrayList<>();
            collectFiles(rootDir, recursive, allowedExts, candidates);
            for (File f : candidates) {
                try {
                    String content = readUtf8(f);
                    Matcher m = pattern.matcher(content);
                    int fileHits = 0;
                    while (m.find()) {
                        fileHits++;
                        if (m.start() == m.end() && m.end() < content.length()) {
                            m.region(m.end() + 1, content.length());
                        } else if (m.start() == m.end()) {
                            break;
                        }
                    }
                    if (fileHits > 0) {
                        matchedFiles.add(f);
                        totalHits += fileHits;
                    }
                } catch (Exception ignored) {
                }
            }
            pm.dismiss();

            final int finalHits = totalHits;
            AppExecutors.runOnUiIfAlive(activity, () -> {
                if (matchedFiles.isEmpty()) {
                    Extensions.showMessage(activity, R.string.no_matches_found);
                    return;
                }
                new MaterialAlertDialogBuilder(activity)
                        .setTitle(R.string.batch_find_replace)
                        .setMessage(activity.getString(R.string.batch_replace_confirm, finalHits, matchedFiles.size()))
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton(R.string.replace_all, (d, w) ->
                                applyReplace(activity, matchedFiles, pattern, replacement, useRegex))
                        .show();
            });
        });
    }

    private static void applyReplace(
            MainActivity activity,
            List<File> files,
            Pattern pattern,
            String replacement,
            boolean useRegex
    ) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        AppExecutors.io().execute(() -> {
            int updated = 0;
            String literalRep = useRegex ? replacement : Matcher.quoteReplacement(replacement);
            try {
                for (File f : files) {
                    String src = readUtf8(f);
                    String out = pattern.matcher(src).replaceAll(literalRep);
                    if (!out.equals(src)) {
                        try (FileOutputStream fos = new FileOutputStream(f)) {
                            fos.write(out.getBytes(StandardCharsets.UTF_8));
                        }
                        updated++;
                    }
                }
                pm.dismiss();
                final int finalUpdated = updated;
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    Extensions.showMessage(activity, activity.getString(R.string.batch_replace_done, finalUpdated));
                    activity.reloadCurrentFolder();
                });
            } catch (Exception e) {
                pm.dismiss();
                new ErrorUtil(activity).showError(e);
            }
        });
    }

    private static Set<String> parseExtensions(String raw) {
        Set<String> set = new HashSet<>();
        if (raw == null || raw.trim().isEmpty() || "*".equals(raw.trim())) return set;
        for (String part : raw.split("[,;\\s]+")) {
            String p = part.trim().toLowerCase(Locale.ROOT);
            if (!p.isEmpty()) {
                if (!p.startsWith(".")) p = "." + p;
                set.add(p);
            }
        }
        return set;
    }

    private static void collectFiles(File dir, boolean recursive, Set<String> exts, List<File> out) {
        if (dir == null || !dir.isDirectory()) return;
        File[] list = dir.listFiles();
        if (list == null) return;
        for (File f : list) {
            if (out.size() >= 3000) return;
            if (f.isDirectory()) {
                if (recursive) collectFiles(f, true, exts, out);
            } else if (f.isFile() && f.length() > 0 && f.length() <= MAX_FILE_BYTES) {
                String lower = f.getName().toLowerCase(Locale.ROOT);
                if (exts.isEmpty()) {
                    int dot = lower.lastIndexOf('.');
                    String ext = dot >= 0 ? lower.substring(dot) : "";
                    if (FileUtils.matchExt(ext, FileUtils.TEXT_EXTS)) out.add(f);
                } else {
                    for (String ext : exts) {
                        if (lower.endsWith(ext)) {
                            out.add(f);
                            break;
                        }
                    }
                }
            }
        }
    }

    private static String readUtf8(File file) throws IOException {
        try (FileInputStream fis = new FileInputStream(file);
             ByteArrayOutputStream baos = new ByteArrayOutputStream((int) Math.min(file.length(), 65536))) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = fis.read(buf)) != -1) baos.write(buf, 0, n);
            return new String(baos.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
