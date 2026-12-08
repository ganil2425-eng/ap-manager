package io.github.abdurazaaqmohammed.feature.apk;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Environment;
import android.text.TextUtils;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;

import io.github.abdurazaaqmohammed.MPManager.R;
import io.github.abdurazaaqmohammed.util.io.FileUtils;

/**
 * Transparent audit log recording every patch, conversion, signing, and binary edit
 * applied to APKs, DEX classes, XML/ARSC entries, and native .so libraries.
 */
public final class PatchAuditLog {

    public static final class Entry {
        public final String timestamp;
        public final String target;
        public final String category;
        public final String summary;
        public final String details;

        Entry(String timestamp, String target, String category, String summary, String details) {
            this.timestamp = timestamp;
            this.target = target;
            this.category = category;
            this.summary = summary;
            this.details = details;
        }
    }

    private static final int MAX_MEMORY_ENTRIES = 250;
    private static final String LOG_FILE_NAME = "patch_audit_log.txt";
    private static final List<Entry> MEMORY_ENTRIES = Collections.synchronizedList(new ArrayList<>());

    private PatchAuditLog() {}

    public static void record(Context context, String target, String category, String summary, String details) {
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
        String safeTarget = target != null ? target : "unknown";
        String safeCat = category != null ? category : "PATCH";
        String safeSum = summary != null ? summary : "";
        String safeDet = details != null ? details : "";
        Entry entry = new Entry(ts, safeTarget, safeCat, safeSum, safeDet);

        synchronized (MEMORY_ENTRIES) {
            MEMORY_ENTRIES.add(0, entry);
            while (MEMORY_ENTRIES.size() > MAX_MEMORY_ENTRIES) {
                MEMORY_ENTRIES.remove(MEMORY_ENTRIES.size() - 1);
            }
        }

        if (context != null) {
            try {
                File logFile = new File(context.getFilesDir(), LOG_FILE_NAME);
                String block = "[" + ts + "] [" + safeCat + "] " + safeTarget + "\n"
                        + "  Summary: " + safeSum + "\n"
                        + (safeDet.isEmpty() ? "" : "  Details:\n    " + safeDet.replace("\n", "\n    ") + "\n")
                        + "--------------------------------------------------\n";
                try (FileOutputStream fos = new FileOutputStream(logFile, true)) {
                    fos.write(block.getBytes(StandardCharsets.UTF_8));
                }
            } catch (Exception ignored) {
            }
        }
    }

    public static String buildReport(Context context, String targetFilter) {
        StringBuilder sb = new StringBuilder();
        synchronized (MEMORY_ENTRIES) {
            for (Entry e : MEMORY_ENTRIES) {
                if (!TextUtils.isEmpty(targetFilter)
                        && !e.target.toLowerCase(Locale.ROOT).contains(targetFilter.toLowerCase(Locale.ROOT))) {
                    continue;
                }
                sb.append("[").append(e.timestamp).append("] [").append(e.category).append("] ")
                        .append(e.target).append('\n')
                        .append("  Summary: ").append(e.summary).append('\n');
                if (!e.details.isEmpty()) {
                    sb.append("  Exact Changes:\n    ").append(e.details.replace("\n", "\n    ")).append('\n');
                }
                sb.append("--------------------------------------------------\n");
            }
        }
        if (sb.length() == 0 && context != null) {
            File logFile = new File(context.getFilesDir(), LOG_FILE_NAME);
            if (logFile.isFile()) {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(new FileInputStream(logFile), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        sb.append(line).append('\n');
                    }
                } catch (Exception ignored) {
                }
            }
        }
        if (sb.length() == 0) {
            return "No patches recorded yet in this session.\nEvery DEX, Java-bridge, .so, Signature-Kill, PairIP, and Converter action logs exact changed targets here.";
        }
        return sb.toString();
    }

    public static void showDialog(Context context, String targetFilter) {
        if (context == null) return;
        String report = buildReport(context, targetFilter);
        TextView tv = new TextView(context);
        tv.setText(report);
        tv.setTextIsSelectable(true);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(12);
        int pad = Math.round(16 * context.getResources().getDisplayMetrics().density);
        tv.setPadding(pad, pad, pad, pad);
        ScrollView sv = new ScrollView(context);
        sv.addView(tv);

        new MaterialAlertDialogBuilder(context)
                .setTitle("Patch Audit Log")
                .setView(sv)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton("Export Dump", (d, w) -> exportReport(context, report))
                .setNegativeButton("Copy", (d, w) -> {
                    ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("patch_audit_log", report));
                        Toast.makeText(context, context.getString(R.string.copied_to_clipboard, "Patch Audit Log"), Toast.LENGTH_SHORT).show();
                    }
                })
                .show();
    }

    private static void exportReport(Context context, String report) {
        try {
            File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
            if (!dir.isDirectory()) dir.mkdirs();
            File out = FileUtils.getUnusedFile(new File(dir, "ap_patch_audit_" + System.currentTimeMillis() + ".txt"));
            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(report.getBytes(StandardCharsets.UTF_8));
            }
            Toast.makeText(context, "Saved: " + out.getAbsolutePath(), Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(context, "Export failed: " + e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }
}
