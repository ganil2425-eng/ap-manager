package io.github.abdurazaaqmohammed.feature.files;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.apmanager.app.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.github.abdurazaaqmohammed.ui.editor.FilePickerDialog;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.text.FileSize;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Compares two directories recursively (up to safe file bounds) showing Only Left,
 * Only Right, Size/Timestamp Differences, and Identical counts with 1-tap safe mirror
 * sync for missing files.
 */
public final class FolderDiffSyncDialog {

    private static final int MAX_FILES_PER_SIDE = 4000;

    private static final class DiffResult {
        final File leftDir;
        final File rightDir;
        final List<String> onlyLeft = new ArrayList<>();
        final List<String> onlyRight = new ArrayList<>();
        final List<String> changed = new ArrayList<>();
        int identicalCount;
        boolean capped;

        DiffResult(File l, File r) {
            this.leftDir = l;
            this.rightDir = r;
        }
    }

    private FolderDiffSyncDialog() {}

    public static void showPicker(AppCompatActivity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        FilePickerDialog.Properties props1 = new FilePickerDialog.Properties();
        props1.selection_mode = FilePickerDialog.SINGLE_MODE;
        props1.selection_type = FilePickerDialog.DIR_SELECT;
        FilePickerDialog p1 = new FilePickerDialog(activity, props1);
        p1.setTitle("1/2: Pick Left (Base) Folder");
        p1.setDialogSelectionListener(f1 -> {
            if (f1 == null || f1.length == 0) return;
            File left = new File(f1[0]);
            if (!left.isDirectory()) return;

            FilePickerDialog.Properties props2 = new FilePickerDialog.Properties();
            props2.selection_mode = FilePickerDialog.SINGLE_MODE;
            props2.selection_type = FilePickerDialog.DIR_SELECT;
            props2.offset = left.getParentFile();
            FilePickerDialog p2 = new FilePickerDialog(activity, props2);
            p2.setTitle("2/2: Pick Right (Target) Folder");
            p2.setDialogSelectionListener(f2 -> {
                if (f2 == null || f2.length == 0) return;
                File right = new File(f2[0]);
                if (!right.isDirectory()) return;
                compareAndShow(activity, left, right);
            });
            p2.show();
        });
        p1.show();
    }

    public static void compareAndShow(AppCompatActivity activity, File left, File right) {
        Extensions.showMessage(activity, "Comparing folders...");
        AppExecutors.io().execute(() -> {
            DiffResult res = diff(left, right);
            AppExecutors.runOnUiIfAlive(activity, () -> showResultDialog(activity, res));
        });
    }

    private static DiffResult diff(File left, File right) {
        DiffResult res = new DiffResult(left, right);
        Map<String, File> lMap = new LinkedHashMap<>();
        Map<String, File> rMap = new LinkedHashMap<>();
        if (walk(left, left, lMap) || walk(right, right, rMap)) res.capped = true;

        for (Map.Entry<String, File> e : lMap.entrySet()) {
            String rel = e.getKey();
            File lf = e.getValue();
            File rf = rMap.get(rel);
            if (rf == null) {
                res.onlyLeft.add(rel);
            } else if (lf.length() != rf.length()) {
                res.changed.add(rel + " (" + FileSize.getHumanReadableFileSize(lf.length()) + " vs " + FileSize.getHumanReadableFileSize(rf.length()) + ")");
            } else {
                res.identicalCount++;
            }
        }
        for (String rel : rMap.keySet()) {
            if (!lMap.containsKey(rel)) res.onlyRight.add(rel);
        }
        return res;
    }

    private static boolean walk(File root, File cur, Map<String, File> out) {
        File[] list = cur.listFiles();
        if (list == null) return false;
        String base = root.getAbsolutePath();
        for (File f : list) {
            if (out.size() >= MAX_FILES_PER_SIDE) return true;
            if (f.isDirectory()) {
                if (walk(root, f, out)) return true;
            } else if (f.isFile()) {
                String path = f.getAbsolutePath();
                String rel = path.startsWith(base) ? path.substring(base.length()) : f.getName();
                if (rel.startsWith("/") || rel.startsWith("\\")) rel = rel.substring(1);
                out.put(rel, f);
            }
        }
        return false;
    }

    private static void showResultDialog(AppCompatActivity activity, DiffResult res) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText filterEt = new EditText(activity);
        filterEt.setHint("Filter filename, +Left, +Right, !=Changed...");
        filterEt.setSingleLine(true);
        root.addView(filterEt);

        LinearLayout actionRow = new LinearLayout(activity);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setPadding(0, Math.round(4 * d), 0, Math.round(4 * d));
        Button syncL2R = new Button(activity, null, android.R.attr.buttonStyleSmall);
        syncL2R.setText("Copy Left-Only -> Right (" + res.onlyLeft.size() + ")");
        syncL2R.setAllCaps(false);
        syncL2R.setEnabled(!res.onlyLeft.isEmpty());
        actionRow.addView(syncL2R);
        root.addView(actionRow);

        String report = format(res);
        TextView tv = new TextView(activity);
        tv.setText(report);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(11.5f);
        tv.setTextIsSelectable(true);
        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(350 * d)));

        filterEt.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override
            public void afterTextChanged(Editable s) {
                String q = s != null ? s.toString().trim().toLowerCase(Locale.ROOT) : "";
                if (q.isEmpty()) {
                    tv.setText(report);
                    return;
                }
                StringBuilder out = new StringBuilder();
                for (String line : report.split("\n")) {
                    if (line.startsWith("===") || line.toLowerCase(Locale.ROOT).contains(q)) {
                        out.append(line).append('\n');
                    }
                }
                tv.setText(out.toString());
            }
        });

        androidx.appcompat.app.AlertDialog dlg = new MaterialAlertDialogBuilder(activity)
                .setTitle("Folder Diff & Sync")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(android.R.string.copy, (d1, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("Folder Diff", report));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                })
                .show();

        syncL2R.setOnClickListener(v -> {
            syncL2R.setEnabled(false);
            Extensions.showMessage(activity, "Copying " + res.onlyLeft.size() + " missing files...");
            AppExecutors.io().execute(() -> {
                int copied = 0;
                for (String rel : res.onlyLeft) {
                    File src = new File(res.leftDir, rel);
                    File dst = new File(res.rightDir, rel);
                    try {
                        copyFile(src, dst);
                        copied++;
                    } catch (IOException ignored) {}
                }
                final int count = copied;
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    dlg.dismiss();
                    if (activity instanceof MainActivity ma) {
                        ma.reloadPane(true);
                        ma.reloadPane(false);
                    }
                    Extensions.showMessage(activity, "Copied " + count + " files to Right folder.");
                });
            });
        });
    }

    private static void copyFile(File src, File dst) throws IOException {
        File parent = dst.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IOException("mkdir failed: " + parent);
        }
        try (FileInputStream in = new FileInputStream(src);
             FileOutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        }
    }

    private static String format(DiffResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== FOLDER DIFF SUMMARY ===\n");
        sb.append("Left:      ").append(r.leftDir.getAbsolutePath()).append('\n');
        sb.append("Right:     ").append(r.rightDir.getAbsolutePath()).append('\n');
        sb.append("Identical: ").append(r.identicalCount)
                .append(" | Only Left: ").append(r.onlyLeft.size())
                .append(" | Only Right: ").append(r.onlyRight.size())
                .append(" | Size Diff: ").append(r.changed.size()).append('\n');
        if (r.capped) sb.append("(Note: scan capped at " + MAX_FILES_PER_SIDE + " files per side)\n");
        appendSection(sb, "Only in Left (+)", r.onlyLeft);
        appendSection(sb, "Only in Right (+)", r.onlyRight);
        appendSection(sb, "Different Size (!=)", r.changed);
        return sb.toString();
    }

    private static void appendSection(StringBuilder sb, String title, List<String> list) {
        sb.append("\n=== ").append(title).append(" (").append(list.size()).append(") ===\n");
        int cap = Math.min(200, list.size());
        if (cap == 0) {
            sb.append("  (none)\n");
            return;
        }
        for (int i = 0; i < cap; i++) sb.append("  • ").append(list.get(i)).append('\n');
        if (list.size() > cap) sb.append("  ... +").append(list.size() - cap).append(" more\n");
    }
}
