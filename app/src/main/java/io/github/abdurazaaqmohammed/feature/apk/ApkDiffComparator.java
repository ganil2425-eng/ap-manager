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

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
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
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.editor.FilePickerDialog;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.util.text.FileSize;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Compares two APK builds (v1 vs v2) across manifest metadata, permissions,
 * exported/declared components, native .so libraries, entry sizes, and DEX classes.
 */
public final class ApkDiffComparator {

    private static final int ATTR_NAME = 0x01010003;

    private static final class Snapshot {
        String name;
        long fileBytes;
        String pkg = "";
        int versionCode = -1;
        String versionName = "";
        int minSdk = -1;
        int targetSdk = -1;
        long dexBytes, libBytes, resBytes, assetsBytes;
        final Set<String> permissions = new LinkedHashSet<>();
        final Set<String> components = new LinkedHashSet<>();
        final Set<String> nativeLibs = new LinkedHashSet<>();
        final Set<String> classes = new LinkedHashSet<>();
    }

    private ApkDiffComparator() {}

    public static void pickAndCompare(MainActivity activity, DialogUtil dialogUtil, File baseApk) {
        if (activity == null || baseApk == null || !baseApk.isFile()) return;
        FilePickerDialog.Properties props = new FilePickerDialog.Properties();
        props.selection_mode = FilePickerDialog.SINGLE_MODE;
        props.selection_type = FilePickerDialog.FILE_SELECT;
        props.offset = baseApk.getParentFile();
        props.extensions = new String[]{"apk", ".apk"};
        props.restoreLastPath = false;
        FilePickerDialog picker = new FilePickerDialog(activity, props);
        picker.setTitle("Compare \"" + baseApk.getName() + "\" with second APK");
        picker.setDialogSelectionListener(files -> {
            if (files == null || files.length == 0) return;
            File other = new File(files[0]);
            if (!other.isFile()) {
                Extensions.showMessage(activity, R.string.cannot_open_item);
                return;
            }
            compare(activity, dialogUtil, baseApk, other);
        });
        picker.show();
    }

    public static void compare(MainActivity activity, DialogUtil dialogUtil, File apkA, File apkB) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Comparing APKs...");
        AppExecutors.io().execute(() -> {
            try {
                String report = buildDiff(apkA, apkB);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    showReport(activity, dialogUtil, report);
                });
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
            }
        });
    }

    private static String buildDiff(File apkA, File apkB) throws Exception {
        Snapshot a = capture(apkA);
        Snapshot b = capture(apkB);

        StringBuilder sb = new StringBuilder();
        sb.append("=== APK v1 vs v2 DIFF REPORT ===\n");
        sb.append("Base (A):   ").append(a.name).append(" (").append(FileSize.getHumanReadableFileSize(a.fileBytes)).append(")\n");
        sb.append("Target (B): ").append(b.name).append(" (").append(FileSize.getHumanReadableFileSize(b.fileBytes)).append(")\n");
        long totalDelta = b.fileBytes - a.fileBytes;
        sb.append("Size Delta: ").append(formatSignedBytes(totalDelta)).append("\n\n");

        sb.append("=== Manifest & SDK Delta ===\n");
        sb.append("Package: ").append(a.pkg).append(" -> ").append(b.pkg).append('\n');
        sb.append("Version: ").append(a.versionName).append(" (").append(a.versionCode).append(") -> ")
                .append(b.versionName).append(" (").append(b.versionCode).append(")\n");
        sb.append("minSdk / targetSdk: ").append(a.minSdk).append('/').append(a.targetSdk)
                .append(" -> ").append(b.minSdk).append('/').append(b.targetSdk).append('\n');

        sb.append("\n=== Category Size Delta (Compressed) ===\n");
        sb.append("  • DEX:    ").append(formatSignedBytes(b.dexBytes - a.dexBytes)).append('\n');
        sb.append("  • Libs:   ").append(formatSignedBytes(b.libBytes - a.libBytes)).append('\n');
        sb.append("  • Res:    ").append(formatSignedBytes(b.resBytes - a.resBytes)).append('\n');
        sb.append("  • Assets: ").append(formatSignedBytes(b.assetsBytes - a.assetsBytes)).append('\n');

        appendSetDiff(sb, "Permissions", a.permissions, b.permissions, 80);
        appendSetDiff(sb, "Components (Activities/Services/Receivers/Providers)", a.components, b.components, 80);
        appendSetDiff(sb, "Native Libraries (.so)", a.nativeLibs, b.nativeLibs, 80);
        appendSetDiff(sb, "App DEX Classes (non-framework)", a.classes, b.classes, 80);

        return sb.toString();
    }

    private static Snapshot capture(File apk) throws Exception {
        Snapshot s = new Snapshot();
        s.name = apk.getName();
        s.fileBytes = apk.length();

        try (ZipFile zip = new ZipFile(apk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory() || fh.getFileName() == null) continue;
                String n = fh.getFileName();
                long c = Math.max(0L, fh.getCompressedSize());
                if (n.startsWith("classes") && n.endsWith(".dex") && !n.contains("/")) s.dexBytes += c;
                else if (n.startsWith("lib/")) {
                    s.libBytes += c;
                    if (n.endsWith(".so")) s.nativeLibs.add(n);
                } else if (n.startsWith("res/") || "resources.arsc".equals(n)) s.resBytes += c;
                else if (n.startsWith("assets/")) s.assetsBytes += c;
            }
            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr != null) {
                try (InputStream is = zip.getInputStream(manHdr)) {
                    AndroidManifestBlock man = AndroidManifestBlock.load(new ByteArrayInputStream(readBounded(is)));
                    if (man.getPackageName() != null) s.pkg = man.getPackageName();
                    try { Integer vc = man.getVersionCode(); if (vc != null) s.versionCode = vc; } catch (Exception ignored) {}
                    try { String vn = man.getVersionName(); if (vn != null) s.versionName = vn; } catch (Exception ignored) {}
                    try { Integer ms = man.getMinSdkVersion(); if (ms != null) s.minSdk = ms; } catch (Exception ignored) {}
                    try { Integer ts = man.getTargetSdkVersion(); if (ts != null) s.targetSdk = ts; } catch (Exception ignored) {}
                    readManifestSets(man, s);
                }
            }
        }

        try {
            MultiDexContainer<? extends DexBackedDexFile> container = DexFileFactory.loadDexContainer(apk, null);
            for (String entryName : container.getDexEntryNames()) {
                MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
                if (entry == null) continue;
                for (ClassDef cd : entry.getDexFile().getClasses()) {
                    String t = cd.getType();
                    if (t.startsWith("Landroid/") || t.startsWith("Landroidx/")
                            || t.startsWith("Lkotlin/") || t.startsWith("Ljava/")) continue;
                    if (s.classes.size() < 12000) {
                        s.classes.add(toJavaName(t));
                    }
                }
            }
        } catch (Throwable ignored) {}
        return s;
    }

    private static void readManifestSets(AndroidManifestBlock man, Snapshot s) {
        ResXmlElement root = man.getManifestElement();
        if (root != null) {
            for (Iterator<ResXmlElement> it = root.getElements(); it.hasNext(); ) {
                ResXmlElement el = it.next();
                if ("uses-permission".equals(el.getName())) {
                    ResXmlAttribute na = el.searchAttributeByResourceId(ATTR_NAME);
                    if (na != null && na.getValueAsString() != null) s.permissions.add(na.getValueAsString());
                }
            }
        }
        ResXmlElement app = man.getApplicationElement();
        if (app != null) {
            for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                ResXmlElement el = it.next();
                String tag = el.getName();
                if (!"activity".equals(tag) && !"activity-alias".equals(tag)
                        && !"service".equals(tag) && !"receiver".equals(tag) && !"provider".equals(tag)) continue;
                ResXmlAttribute na = el.searchAttributeByResourceId(ATTR_NAME);
                if (na != null && na.getValueAsString() != null) {
                    s.components.add(tag + ": " + na.getValueAsString());
                }
            }
        }
    }

    private static void appendSetDiff(StringBuilder sb, String title, Set<String> a, Set<String> b, int cap) {
        Set<String> added = new LinkedHashSet<>(b);
        added.removeAll(a);
        Set<String> removed = new LinkedHashSet<>(a);
        removed.removeAll(b);

        sb.append("\n=== ").append(title).append(" (+").append(added.size())
                .append(" / -").append(removed.size()).append(") ===\n");
        if (added.isEmpty() && removed.isEmpty()) {
            sb.append("  (unchanged)\n");
            return;
        }
        int c = 0;
        for (String item : added) {
            if (c++ >= cap) {
                sb.append("  ... +").append(added.size() - cap).append(" more added\n");
                break;
            }
            sb.append("  + ").append(item).append('\n');
        }
        c = 0;
        for (String item : removed) {
            if (c++ >= cap) {
                sb.append("  ... -").append(removed.size() - cap).append(" more removed\n");
                break;
            }
            sb.append("  - ").append(item).append('\n');
        }
    }

    private static void showReport(MainActivity activity, DialogUtil dialogUtil, String report) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText filterEdit = new EditText(activity);
        filterEdit.setHint("Filter +added, -removed, permission, class...");
        filterEdit.setSingleLine(true);
        root.addView(filterEdit);

        TextView tv = new TextView(activity);
        tv.setText(report);
        tv.setTextIsSelectable(true);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(11.5f);
        tv.setPadding(0, Math.round(8 * d), 0, Math.round(8 * d));

        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(420 * d)));

        filterEdit.addTextChangedListener(new TextWatcher() {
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

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("APK v1 vs v2 Diff")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(android.R.string.copy, (d1, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("APK Diff Report", report));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                })
                .create());
    }

    private static String formatSignedBytes(long delta) {
        if (delta == 0) return "0 B (no change)";
        return (delta > 0 ? "+" : "-") + FileSize.getHumanReadableFileSize(Math.abs(delta));
    }

    private static String toJavaName(String dexDesc) {
        if (dexDesc == null) return "";
        String s = dexDesc;
        if (s.startsWith("L") && s.endsWith(";")) s = s.substring(1, s.length() - 1);
        return s.replace('/', '.');
    }

    private static byte[] readBounded(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        int total = 0;
        while ((n = is.read(buf)) != -1) {
            total += n;
            if (total > 8 * 1024 * 1024) throw new IOException("Manifest exceeds 8 MB limit");
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }
}
