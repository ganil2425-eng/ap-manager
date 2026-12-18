package io.github.ap_manager.feature.apk;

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
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.apmanager.app.R;
import io.github.ap_manager.feature.apk.nativelib.ElfParser;
import io.github.ap_manager.ui.common.util.DialogUtil;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.nativecore.RustFastCore;
import io.github.ap_manager.util.misc.ErrorUtil;
import io.github.ap_manager.util.text.FileSize;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Audits APK size/bloat breakdown (DEX, native ABIs, resources, duplicate CRC entries)
 * and checks 16 KB ELF page-alignment + Android 15/16 readiness compliance.
 */
public final class ApkBloatAndCompatAnalyzer {

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_EXPORTED = 0x01010010;
    private static final int ATTR_DEBUGGABLE = 0x0101000f;
    private static final int ATTR_EXTRACT_NATIVE = 0x010104ea;

    private ApkBloatAndCompatAnalyzer() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Analyzing APK bloat, 16KB ELF alignment & compat...");
        AppExecutors.io().execute(() -> {
            try {
                String report = analyze(activity, apk);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    showReportDialog(activity, dialogUtil, apk, report);
                });
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
            }
        });
    }

    public static String analyze(Context ctx, File apk) throws Exception {
        long dexRaw = 0, dexComp = 0;
        long libRaw = 0, libComp = 0;
        long resRaw = 0, resComp = 0;
        long assetsRaw = 0, assetsComp = 0;
        long otherRaw = 0, otherComp = 0;

        Map<String, Long> abiComp = new LinkedHashMap<>();
        List<FileHeader> largest = new ArrayList<>();
        Map<String, List<String>> dupByCrcSize = new HashMap<>();
        List<String> so16kbIssues = new ArrayList<>();
        List<String> so16kbPass = new ArrayList<>();
        List<String> compatIssues = new ArrayList<>();

        File cacheDir = ctx.getCacheDir();
        AndroidManifestBlock manifest = null;

        RustFastCore.Elf16KbAuditResult rust16Kb = RustFastCore.auditApk16KbElf(apk);
        if (rust16Kb != null) {
            so16kbPass.addAll(rust16Kb.passed);
            so16kbIssues.addAll(rust16Kb.failed);
        }
        boolean check16KbInJava = (rust16Kb == null);

        try (ZipFile zip = new ZipFile(apk)) {
            for (FileHeader fh : zip.getFileHeaders()) {
                if (fh == null || fh.isDirectory()) continue;
                String name = fh.getFileName();
                if (name == null) continue;
                long raw = Math.max(0L, fh.getUncompressedSize());
                long comp = Math.max(0L, fh.getCompressedSize());
                largest.add(fh);

                if (raw > 4096 && fh.getCrc() != 0) {
                    String key = fh.getCrc() + ":" + raw;
                    dupByCrcSize.computeIfAbsent(key, k -> new ArrayList<>()).add(name);
                }

                if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains("/")) {
                    dexRaw += raw;
                    dexComp += comp;
                } else if (name.startsWith("lib/")) {
                    libRaw += raw;
                    libComp += comp;
                    String rest = name.substring(4);
                    int sl = rest.indexOf('/');
                    String abi = sl > 0 ? rest.substring(0, sl) : "unknown";
                    abiComp.put(abi, abiComp.getOrDefault(abi, 0L) + comp);

                    if (check16KbInJava && name.endsWith(".so") && (abi.equals("arm64-v8a") || abi.equals("x86_64"))) {
                        checkElf16KbAlignment(zip, fh, cacheDir, so16kbPass, so16kbIssues);
                    }
                } else if (name.startsWith("res/") || "resources.arsc".equals(name)) {
                    resRaw += raw;
                    resComp += comp;
                } else if (name.startsWith("assets/")) {
                    assetsRaw += raw;
                    assetsComp += comp;
                } else {
                    otherRaw += raw;
                    otherComp += comp;
                }
            }

            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr != null) {
                try (InputStream is = zip.getInputStream(manHdr)) {
                    manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readBounded(is)));
                }
            }
        }

        if (manifest != null) {
            auditManifestCompat(manifest, compatIssues);
        }

        largest.sort(Comparator.comparingLong(FileHeader::getCompressedSize).reversed());

        StringBuilder sb = new StringBuilder();
        sb.append("=== APK BLOAT, 16KB ELF & COMPATIBILITY AUDIT ===\n");
        sb.append("File: ").append(apk.getName()).append(" (").append(FileSize.getHumanReadableFileSize(apk.length())).append(")\n\n");

        sb.append("=== 1. Size Breakdown (Compressed / Uncompressed) ===\n");
        appendSizeLine(sb, "DEX Code", dexComp, dexRaw);
        appendSizeLine(sb, "Native Libs (lib/)", libComp, libRaw);
        appendSizeLine(sb, "Resources (res + arsc)", resComp, resRaw);
        appendSizeLine(sb, "Assets (assets/)", assetsComp, assetsRaw);
        appendSizeLine(sb, "Other + META-INF", otherComp, otherRaw);

        if (!abiComp.isEmpty()) {
            sb.append("\n=== 2. Native ABI Weight ===\n");
            for (Map.Entry<String, Long> e : abiComp.entrySet()) {
                sb.append("  • ").append(e.getKey()).append(": ").append(FileSize.getHumanReadableFileSize(e.getValue())).append('\n');
            }
        }

        sb.append("\n=== 3. Top 12 Largest Entries ===\n");
        int topLimit = Math.min(12, largest.size());
        for (int i = 0; i < topLimit; i++) {
            FileHeader fh = largest.get(i);
            sb.append("  • ").append(FileSize.getHumanReadableFileSize(fh.getCompressedSize()))
                    .append(" (raw ").append(FileSize.getHumanReadableFileSize(fh.getUncompressedSize())).append(") -> ")
                    .append(fh.getFileName()).append('\n');
        }

        long wastedBytes = 0;
        List<String> dupNotes = new ArrayList<>();
        for (List<String> group : dupByCrcSize.values()) {
            if (group.size() > 1) {
                if (dupNotes.size() < 12) {
                    dupNotes.add(group.size() + "x identical: " + group.get(0) + " == " + group.get(1));
                }
                for (FileHeader fh : largest) {
                    if (group.get(0).equals(fh.getFileName())) {
                        wastedBytes += fh.getCompressedSize() * (group.size() - 1L);
                        break;
                    }
                }
            }
        }
        sb.append("\n=== 4. Duplicate Content Check ===\n");
        sb.append("Estimated duplicate compressed weight (>4KB): ").append(FileSize.getHumanReadableFileSize(wastedBytes)).append('\n');
        if (dupNotes.isEmpty()) sb.append("  (no significant duplicates)\n");
        else for (String dn : dupNotes) sb.append("  • ").append(dn).append('\n');

        sb.append("\n=== 5. Android 15/16 16 KB ELF Page-Alignment ===\n");
        if (so16kbIssues.isEmpty() && so16kbPass.isEmpty()) {
            sb.append("  (no 64-bit .so native libraries found)\n");
        } else {
            sb.append("Passed 16KB align: ").append(so16kbPass.size())
                    .append(" | Legacy 4KB (<16KB): ").append(so16kbIssues.size()).append('\n');
            for (String issue : so16kbIssues) sb.append("  ! FAIL: ").append(issue).append('\n');
            for (int i = 0; i < Math.min(8, so16kbPass.size()); i++) {
                sb.append("  ✓ PASS: ").append(so16kbPass.get(i)).append('\n');
            }
        }

        sb.append("\n=== 6. Android 12–16 Manifest Readiness ===\n");
        if (compatIssues.isEmpty()) sb.append("  ✓ No manifest readiness issues detected\n");
        else for (String ci : compatIssues) sb.append("  • ").append(ci).append('\n');

        return sb.toString();
    }

    private static void checkElf16KbAlignment(ZipFile zip, FileHeader fh, File cacheDir,
                                              List<String> passOut, List<String> failOut) {
        File tmp = null;
        try {
            tmp = File.createTempFile("elfhdr_", ".so", cacheDir);
            try (InputStream is = zip.getInputStream(fh);
                 FileOutputStream fos = new FileOutputStream(tmp)) {
                byte[] buf = new byte[8192];
                int total = 0;
                int n;
                // ELF header + program headers live at the very start of the file.
                while (total < 65536 && (n = is.read(buf, 0, Math.min(buf.length, 65536 - total))) != -1) {
                    fos.write(buf, 0, n);
                    total += n;
                }
            }
            try (RandomAccessFile raf = new RandomAccessFile(tmp, "r");
                 ElfParser parser = new ElfParser(raf)) {
                long minLoadAlign = Long.MAX_VALUE;
                int loadCount = 0;
                for (ElfParser.ProgramHeader ph : parser.segments()) {
                    if (ph.type == 1 /* PT_LOAD */) {
                        loadCount++;
                        if (ph.align > 0 && ph.align < minLoadAlign) {
                            minLoadAlign = ph.align;
                        }
                    }
                }
                if (loadCount == 0 || minLoadAlign == Long.MAX_VALUE) {
                    failOut.add(fh.getFileName() + " (no PT_LOAD alignment)");
                } else if (minLoadAlign < 16384L) {
                    failOut.add(fh.getFileName() + " (p_align=" + minLoadAlign + " B, needs >= 16384 B)");
                } else {
                    passOut.add(fh.getFileName() + " (p_align=" + minLoadAlign + " B)");
                }
            }
        } catch (Exception e) {
            failOut.add(fh.getFileName() + " (ELF parse error: " + e.getMessage() + ")");
        } finally {
            if (tmp != null && !tmp.delete()) tmp.deleteOnExit();
        }
    }

    private static void auditManifestCompat(AndroidManifestBlock manifest, List<String> issues) {
        Integer minSdk = null;
        Integer tgtSdk = null;
        try { minSdk = manifest.getMinSdkVersion(); } catch (Exception ignored) {}
        try { tgtSdk = manifest.getTargetSdkVersion(); } catch (Exception ignored) {}
        issues.add("SDK levels: minSdk=" + (minSdk != null ? minSdk : "?")
                + ", targetSdk=" + (tgtSdk != null ? tgtSdk : "?"));
        if (tgtSdk != null && tgtSdk < 34) {
            issues.add("targetSdk " + tgtSdk + " is below Android 14 (API 34) Play Store baseline.");
        }

        ResXmlElement app = manifest.getApplicationElement();
        if (app != null) {
            if (getBoolAttr(app, ATTR_DEBUGGABLE)) {
                issues.add("android:debuggable=\"true\" is set in release manifest.");
            }
            ResXmlAttribute extractAttr = app.searchAttributeByResourceId(ATTR_EXTRACT_NATIVE);
            if (extractAttr != null && "true".equalsIgnoreCase(extractAttr.getValueAsString())) {
                issues.add("extractNativeLibs=\"true\" increases install size/time; modern builds prefer false + zipalign 4KB/16KB.");
            }
            Set<String> missingExported = new LinkedHashSet<>();
            for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                ResXmlElement comp = it.next();
                String tag = comp.getName();
                if (!"activity".equals(tag) && !"activity-alias".equals(tag)
                        && !"service".equals(tag) && !"receiver".equals(tag)) continue;
                boolean hasFilter = comp.getElement("intent-filter") != null;
                boolean hasExportedAttr = comp.searchAttributeByResourceId(ATTR_EXPORTED) != null;
                if (hasFilter && !hasExportedAttr) {
                    ResXmlAttribute na = comp.searchAttributeByResourceId(ATTR_NAME);
                    missingExported.add(tag + ":" + (na != null ? na.getValueAsString() : "?"));
                }
            }
            if (!missingExported.isEmpty()) {
                issues.add("Android 12+ Install Failure Risk (" + missingExported.size()
                        + " components with <intent-filter> missing android:exported): "
                        + missingExported.iterator().next());
            }
        }
    }

    private static void showReportDialog(MainActivity activity, DialogUtil dialogUtil, File apk, String report) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText filterEdit = new EditText(activity);
        filterEdit.setHint("Filter ABI, .so, FAIL, PASS, DEX, res...");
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
                .setTitle("APK Bloat & 16KB ELF Audit")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(android.R.string.copy, (d1, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("APK Bloat Report", report));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                })
                .setNegativeButton("Save .txt", (d1, w) -> saveReport(activity, apk, report))
                .create());
    }

    private static void saveReport(MainActivity activity, File apk, String text) {
        AppExecutors.io().execute(() -> {
            File out = new File(apk.getParentFile(), apk.getName() + "_bloat_16kb.txt");
            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(text.getBytes(StandardCharsets.UTF_8));
                AppExecutors.runOnUiIfAlive(activity, () ->
                        Extensions.showMessage(activity, "Saved: " + out.getName()));
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () ->
                        Extensions.showMessage(activity, "Save failed: " + e.getMessage()));
            }
        });
    }

    private static void appendSizeLine(StringBuilder sb, String label, long comp, long raw) {
        sb.append("  • ").append(label).append(": ")
                .append(FileSize.getHumanReadableFileSize(comp)).append(" / raw ").append(FileSize.getHumanReadableFileSize(raw)).append('\n');
    }

    private static boolean getBoolAttr(ResXmlElement el, int attrId) {
        ResXmlAttribute attr = el.searchAttributeByResourceId(attrId);
        if (attr == null) return false;
        try {
            return attr.getValueAsBoolean();
        } catch (Exception ignored) {
            return "true".equalsIgnoreCase(attr.getValueAsString());
        }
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
