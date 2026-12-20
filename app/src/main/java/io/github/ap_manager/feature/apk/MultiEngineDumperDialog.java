package io.github.ap_manager.feature.apk;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.apmanager.app.R;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.github.ap_manager.feature.apk.flutter.FlutterToolsDialog;
import io.github.ap_manager.ui.common.util.DialogUtil;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.io.FileUtils;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.misc.ErrorUtil;
import io.github.ap_manager.util.nativecore.RustFastCore;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * 1-Click Multi-Engine Dumper Hub powered by the Rust native core ({@code libap_fastcore.so})
 * with transparent Java fallback and built-in per-engine guidance.
 *
 * <p>Supports Unity IL2CPP (instant metadata dump + native libil2cppdumper.so self-dumper),
 * Unity Mono (.NET DLLs), Godot (.pck v1/v2 manifest & scripts), Unreal Engine (.pak/.utoc),
 * Flutter (Dart AOT libapp.so & flutter_assets), React Native / Hermes (.hbc), Cocos2d-x,
 * Xamarin / .NET MAUI, GameMaker, Defold, Ren'Py, Web Hybrid / RPG Maker, and DEX / ELF.</p>
 */
public final class MultiEngineDumperDialog {

    private static final class EngineSpec {
        final String id;
        final String title;
        final String subtitle;
        final String guide;
        String confidence;
        String detail;

        EngineSpec(String id, String title, String subtitle, String guide) {
            this.id = id;
            this.title = title;
            this.subtitle = subtitle;
            this.guide = guide;
            this.confidence = "READY";
            this.detail = "";
        }
    }

    private static final EngineSpec[] ALL_ENGINES = {
            new EngineSpec("unity_il2cpp", "Unity IL2CPP Dumper",
                    "global-metadata.dat + Strings + Native dump.cs/script.json",
                    "1) Tap '1-Click Dump' for instant offline global-metadata.dat + strings extraction (no reinstall needed).\n"
                            + "2) Tap 'Inject Self-Dumper' to build an APK containing libil2cppdumper.so — launch it once on your phone to generate full dump.cs + script.json.\n"
                            + "3) Open dump.cs in AP Manager's Text Editor or feed methods to Offline AI Studio."),
            new EngineSpec("unity_mono", "Unity Mono (.NET DLLs)",
                    "Extract Managed/*.dll assemblies & report",
                    "1) Extracts Managed/*.dll files into <apk>_dump/unity_mono/.\n"
                            + "2) Inspect extracted DLLs in a .NET decompiler (ILSpy / dnSpy) or search strings directly inside AP Manager."),
            new EngineSpec("godot", "Godot Engine Dumper (.pck)",
                    "GDPC v1/v2 header, manifest, .gd/.tscn/.tres scripts",
                    "1) Parses Godot .pck (v1 Godot 3 / v2 Godot 4) magic, engine version & full virtual file list into godot_pck_manifest.txt.\n"
                            + "2) Saves raw .pck and extracts loose .gd/.gdc/.tscn/.tres/.cfg files.\n"
                            + "3) Encrypted PCKs are flagged automatically so you know when a project key is used."),
            new EngineSpec("unreal", "Unreal Engine Dumper (.pak/.utoc)",
                    "Inventory .pak/.utoc/.ucas/.obb + .pak footer magic",
                    "1) Scans all UE4/UE5 archives (.pak, .utoc, .ucas, .obb) and native libUE4/libUnreal libraries.\n"
                            + "2) Parses unencrypted .pak footer magic (0x5A6F12E1) & version into unreal_report.txt."),
            new EngineSpec("flutter", "Flutter / Dart AOT Dumper",
                    "libapp.so strings + flutter_assets index & manifests",
                    "1) Extracts AssetManifest.json, FontManifest.json, full asset index & printable Dart/package/URL strings from libapp.so.\n"
                            + "2) Use 'Open Flutter Tools' for SSL check & deep string browser."),
            new EngineSpec("hermes", "React Native / Hermes Dumper",
                    "index.android.bundle HBC header + JS strings",
                    "1) Extracts assets/index.android.bundle, detects Hermes bytecode magic/version/function/string counts.\n"
                            + "2) Dumps readable strings into hermes_strings.txt for fast URL/API/flag lookup."),
            new EngineSpec("cocos", "Cocos2d-x / Creator Dumper",
                    "JS/JSC/Lua/LUAC script dump & manifest",
                    "1) Extracts project.json, manifests & uncompiled .js/.lua scripts (up to 4 MB each) into <apk>_dump/cocos/.\n"
                            + "2) Also lists compiled .jsc/.luac bundles so you can locate game logic quickly."),
            new EngineSpec("xamarin_mono", "Xamarin / .NET MAUI Dumper",
                    "Extract assemblies/*.dll + inventory",
                    "1) Extracts .NET assemblies (*.dll / *.pdb) into <apk>_dump/xamarin_mono/.\n"
                            + "2) Open assemblies with dnSpy / ILSpy or search metadata inside AP Manager."),
            new EngineSpec("gamemaker", "GameMaker Dumper",
                    "game.droid / libyoyo.so inventory",
                    "1) Locates assets/game.droid and native Yoyo libraries into engine_inventory.txt.\n"
                            + "2) Inspect extracted game.droid in UndertaleModTool or AP Manager HEX Editor."),
            new EngineSpec("defold", "Defold Engine Dumper",
                    "game.dmanifest / game.arcd extraction & index",
                    "1) Extracts game.dmanifest and indexes Defold archive assets into <apk>_dump/defold/."),
            new EngineSpec("renpy", "Ren'Py Visual Novel Dumper",
                    "Extract .rpy scripts & .rpa archive index",
                    "1) Extracts readable .rpy scripts and lists .rpa/.rpyc visual novel archives."),
            new EngineSpec("web_hybrid", "Cordova / Capacitor / RPG Maker",
                    "Extract www/ or public/ HTML, JS, CSS & JSON",
                    "1) Extracts HTML/JS/CSS/JSON app source cleanly into <apk>_dump/web_hybrid/.\n"
                            + "2) Preview or edit directly using AP Manager's built-in Text Editor & Web Preview."),
            new EngineSpec("android_dex", "Android DEX & Native ELF Dump",
                    "DEX list + .so ABI matrix + inventory report",
                    "1) Writes a clean inventory of all classes*.dex files, native .so libraries & ABIs.\n"
                            + "2) Pair with Dump Hub -> 'DEX Classes Dump' or 'Root Memory DEX Dump' for packed apps.")
    };

    private MultiEngineDumperDialog() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, ApkInfoDialogs hostDialogs, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        DialogUtil du = dialogUtil != null ? dialogUtil : new DialogUtil(activity);
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Scanning APK engines (Rust fastcore)...");

        AppExecutors.cpu().execute(() -> {
            ScanResult scan = scanApk(apk);
            AppExecutors.runOnUiIfAlive(activity, () -> {
                pm.dismiss();
                showUi(activity, du, hostDialogs, apk, scan);
            });
        });
    }

    private static final class ScanResult {
        String meta = "";
        boolean usedRust;
        final List<EngineSpec> detected = new ArrayList<>();
    }

    private static ScanResult scanApk(File apk) {
        ScanResult sr = new ScanResult();
        Map<String, EngineSpec> byId = new LinkedHashMap<>();
        for (EngineSpec base : ALL_ENGINES) {
            EngineSpec copy = new EngineSpec(base.id, base.title, base.subtitle, base.guide);
            byId.put(copy.id, copy);
        }

        String raw = RustFastCore.scanApkEnginesRaw(apk);
        if (raw != null && !raw.isEmpty()) {
            sr.usedRust = true;
            for (String line : raw.split("\n")) {
                if (line.startsWith("META\t")) {
                    sr.meta = line.substring(5).replace('\t', ' ');
                } else if (line.startsWith("ENGINE\t")) {
                    String[] p = line.split("\t", 5);
                    if (p.length >= 5) {
                        EngineSpec es = byId.get(p[1]);
                        if (es != null) {
                            es.confidence = p[3];
                            es.detail = p[4];
                            sr.detected.add(es);
                        }
                    }
                }
            }
            return sr;
        }

        // Pure-Java fallback when libap_fastcore.so is not loaded (e.g. JVM tests)
        int dex = 0, so = 0;
        Set<String> abis = new LinkedHashSet<>();
        boolean il2cpp = false, mono = false, godot = false, flutter = false, unreal = false;
        boolean hermes = false, cocos = false, xamarin = false, gm = false, defold = false, renpy = false, web = false;
        try (ZipFile zf = new ZipFile(apk)) {
            for (FileHeader fh : zf.getFileHeaders()) {
                if (fh == null || fh.isDirectory() || fh.getFileName() == null) continue;
                String nl = fh.getFileName().toLowerCase(Locale.ROOT);
                if (nl.startsWith("classes") && nl.endsWith(".dex") && !nl.contains("/")) dex++;
                if (nl.startsWith("lib/") && nl.endsWith(".so")) {
                    so++;
                    String[] parts = fh.getFileName().split("/");
                    if (parts.length >= 3) abis.add(parts[1]);
                    if (nl.endsWith("/libil2cpp.so")) il2cpp = true;
                    else if (nl.contains("monodroid") || nl.contains("monosgen")) xamarin = true;
                    else if (nl.contains("/libmono")) mono = true;
                    else if (nl.endsWith("/libgodot_android.so")) godot = true;
                    else if (nl.endsWith("/libflutter.so") || nl.endsWith("/libapp.so")) flutter = true;
                    else if (nl.endsWith("/libue4.so") || nl.endsWith("/libunreal.so")) unreal = true;
                    else if (nl.endsWith("/libhermes.so")) hermes = true;
                    else if (nl.contains("/libcocos")) cocos = true;
                    else if (nl.endsWith("/libyoyo.so")) gm = true;
                    else if (nl.endsWith("/librenpython.so")) renpy = true;
                }
                if (nl.endsWith("global-metadata.dat")) il2cpp = true;
                else if (nl.contains("assets/bin/data/managed/") && nl.endsWith(".dll")) mono = true;
                else if (nl.endsWith(".pck")) godot = true;
                else if (nl.startsWith("assets/flutter_assets/")) flutter = true;
                else if (nl.endsWith(".pak") || nl.endsWith(".utoc") || nl.endsWith(".ucas")) unreal = true;
                else if (nl.equals("assets/index.android.bundle")) hermes = true;
                else if (nl.startsWith("assemblies/") && nl.endsWith(".dll")) xamarin = true;
                else if (nl.equals("assets/game.droid")) gm = true;
                else if (nl.equals("assets/game.dmanifest") || nl.equals("assets/game.arcd")) defold = true;
                else if (nl.startsWith("assets/renpy/") || nl.endsWith(".rpa")) renpy = true;
                else if (nl.equals("assets/www/index.html") || nl.equals("assets/public/index.html")) web = true;
            }
        } catch (Exception ignored) {
        }
        sr.meta = "dex=" + dex + " so=" + so + " abis=" + (abis.isEmpty() ? "none" : String.join(",", abis));
        if (il2cpp) mark(byId, sr.detected, "unity_il2cpp", "HIGH", "libil2cpp.so / global-metadata.dat detected");
        if (mono) mark(byId, sr.detected, "unity_mono", "HIGH", "Unity Mono DLLs detected");
        if (godot) mark(byId, sr.detected, "godot", "HIGH", "Godot .pck / libgodot_android.so detected");
        if (flutter) mark(byId, sr.detected, "flutter", "HIGH", "Flutter assets / libapp.so detected");
        if (unreal) mark(byId, sr.detected, "unreal", "HIGH", "Unreal .pak/.utoc/libUE4 detected");
        if (hermes) mark(byId, sr.detected, "hermes", "HIGH", "React Native / Hermes bundle detected");
        if (cocos) mark(byId, sr.detected, "cocos", "HIGH", "Cocos2d-x libraries detected");
        if (xamarin) mark(byId, sr.detected, "xamarin_mono", "HIGH", "Xamarin / .NET MAUI assemblies detected");
        if (gm) mark(byId, sr.detected, "gamemaker", "HIGH", "GameMaker game.droid detected");
        if (defold) mark(byId, sr.detected, "defold", "HIGH", "Defold archive detected");
        if (renpy) mark(byId, sr.detected, "renpy", "HIGH", "Ren'Py scripts/libs detected");
        if (web) mark(byId, sr.detected, "web_hybrid", "MEDIUM", "Cordova/Capacitor/Web assets detected");
        mark(byId, sr.detected, "android_dex", "BASE", sr.meta);
        return sr;
    }

    private static void mark(Map<String, EngineSpec> byId, List<EngineSpec> out, String id, String conf, String detail) {
        EngineSpec es = byId.get(id);
        if (es != null) {
            es.confidence = conf;
            es.detail = detail;
            out.add(es);
        }
    }

    private static void showUi(MainActivity activity, DialogUtil du, ApkInfoDialogs hostDialogs, File apk, ScanResult scan) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(6 * d), pad, Math.round(6 * d));

        int primary = MaterialColors.getColor(activity, androidx.appcompat.R.attr.colorPrimary, 0xFF38BDF8);
        int surfaceHi = MaterialColors.getColor(activity, com.google.android.material.R.attr.colorSurfaceContainerHigh, 0xFF1E293B);
        int onSurface = MaterialColors.getColor(activity, com.google.android.material.R.attr.colorOnSurface, 0xFFF1F5F9);
        int onVar = MaterialColors.getColor(activity, com.google.android.material.R.attr.colorOnSurfaceVariant, 0xFF94A3B8);

        // Top auto-detected banner
        LinearLayout banner = new LinearLayout(activity);
        banner.setOrientation(LinearLayout.VERTICAL);
        banner.setPadding(Math.round(12 * d), Math.round(10 * d), Math.round(12 * d), Math.round(10 * d));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(surfaceHi);
        bg.setCornerRadius(10 * d);
        bg.setStroke(Math.round(1 * d), primary);
        banner.setBackground(bg);

        TextView head = new TextView(activity);
        EngineSpec top = scan.detected.isEmpty() ? ALL_ENGINES[ALL_ENGINES.length - 1] : scan.detected.get(0);
        head.setText("Detected: " + top.title + (scan.usedRust ? "  [Rust Core]" : "  [Java]"));
        head.setTextColor(primary);
        head.setTextSize(14f);
        head.setTypeface(null, Typeface.BOLD);
        banner.addView(head);

        TextView metaTv = new TextView(activity);
        metaTv.setText(scan.meta + (top.detail.isEmpty() ? "" : "\n" + top.detail));
        metaTv.setTextColor(onVar);
        metaTv.setTextSize(11.5f);
        metaTv.setTypeface(Typeface.MONOSPACE);
        metaTv.setPadding(0, Math.round(4 * d), 0, Math.round(6 * d));
        banner.addView(metaTv);

        MaterialButton oneClickBtn = new MaterialButton(activity);
        oneClickBtn.setText("1-Click Dump: " + top.title);
        oneClickBtn.setTextSize(12f);
        oneClickBtn.setOnClickListener(v -> runOneClickDump(activity, du, apk, top));
        banner.addView(oneClickBtn);

        root.addView(banner);

        TextView listLabel = new TextView(activity);
        listLabel.setText("All Engine Dumpers (Tap for 1-Click Dump + Guide)");
        listLabel.setTextSize(12f);
        listLabel.setTextColor(onVar);
        listLabel.setPadding(0, Math.round(10 * d), 0, Math.round(4 * d));
        root.addView(listLabel);

        LinearLayout listBox = new LinearLayout(activity);
        listBox.setOrientation(LinearLayout.VERTICAL);

        Set<String> detectedIds = new LinkedHashSet<>();
        for (EngineSpec es : scan.detected) {
            detectedIds.add(es.id);
            listBox.addView(buildEngineRow(activity, du, hostDialogs, apk, es, true, primary, surfaceHi, onSurface, onVar, d));
        }
        for (EngineSpec base : ALL_ENGINES) {
            if (!detectedIds.contains(base.id)) {
                listBox.addView(buildEngineRow(activity, du, hostDialogs, apk, base, false, primary, surfaceHi, onSurface, onVar, d));
            }
        }

        ScrollView sv = new ScrollView(activity);
        sv.addView(listBox);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(330 * d)));

        du.styleAlertDialog(du.getDialogBuilder()
                .setTitle("Multi-Engine Dumper — " + apk.getName())
                .setView(root)
                .setNegativeButton(android.R.string.cancel, null)
                .create());
    }

    private static View buildEngineRow(
            MainActivity activity,
            DialogUtil du,
            ApkInfoDialogs hostDialogs,
            File apk,
            EngineSpec spec,
            boolean isDetected,
            int primary,
            int surfaceHi,
            int onSurface,
            int onVar,
            float d) {
        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(Math.round(10 * d), Math.round(8 * d), Math.round(10 * d), Math.round(8 * d));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = Math.round(6 * d);
        card.setLayoutParams(lp);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(surfaceHi);
        bg.setCornerRadius(8 * d);
        if (isDetected && !"BASE".equals(spec.confidence)) {
            bg.setStroke(Math.round(1 * d), primary);
        }
        card.setBackground(bg);

        LinearLayout topRow = new LinearLayout(activity);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(activity);
        title.setText(spec.title);
        title.setTextColor(isDetected && !"BASE".equals(spec.confidence) ? primary : onSurface);
        title.setTextSize(13f);
        title.setTypeface(null, Typeface.BOLD);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        topRow.addView(title);

        TextView badge = new TextView(activity);
        badge.setText(isDetected ? spec.confidence : "TOOL");
        badge.setTextColor(isDetected && !"BASE".equals(spec.confidence) ? primary : onVar);
        badge.setTextSize(10f);
        badge.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        topRow.addView(badge);
        card.addView(topRow);

        TextView sub = new TextView(activity);
        sub.setText(spec.subtitle + (spec.detail.isEmpty() ? "" : "\n" + spec.detail));
        sub.setTextColor(onVar);
        sub.setTextSize(11f);
        sub.setPadding(0, Math.round(2 * d), 0, 0);
        card.addView(sub);

        card.setOnClickListener(v -> showEngineDetailDialog(activity, du, hostDialogs, apk, spec));
        return card;
    }

    private static void showEngineDetailDialog(
            MainActivity activity,
            DialogUtil du,
            ApkInfoDialogs hostDialogs,
            File apk,
            EngineSpec spec) {
        String msg = spec.subtitle + "\n\n"
                + (spec.detail.isEmpty() ? "" : "Scan Details:\n" + spec.detail + "\n\n")
                + "How to Use:\n" + spec.guide;

        com.google.android.material.dialog.MaterialAlertDialogBuilder b = du.getDialogBuilder()
                .setTitle(spec.title)
                .setMessage(msg)
                .setPositiveButton("1-Click Dump", (d, w) -> runOneClickDump(activity, du, apk, spec))
                .setNegativeButton(android.R.string.cancel, null);

        if ("unity_il2cpp".equals(spec.id) && hostDialogs != null) {
            b.setNeutralButton("Inject Self-Dumper", (d, w) -> hostDialogs.showIl2CppDumpDialog(apk, apk.getName()));
        } else if ("flutter".equals(spec.id)) {
            b.setNeutralButton("Open Flutter Tools", (d, w) -> FlutterToolsDialog.showForApk(activity, apk, apk.getName()));
        } else if ("android_dex".equals(spec.id)) {
            b.setNeutralButton("Memory DEX Dump", (d, w) -> JiaguUnpackDialog.show(activity, apk));
        }
        du.styleAlertDialog(b.create());
    }

    private static void runOneClickDump(MainActivity activity, DialogUtil du, File apk, EngineSpec spec) {
        String base = apk.getName().replaceFirst("(?i)\\.apk$", "");
        File parentDir = apk.getParentFile();
        if (parentDir == null || !parentDir.isDirectory() || !parentDir.canWrite()) {
            parentDir = android.os.Environment.getExternalStoragePublicDirectory(
                    android.os.Environment.DIRECTORY_DOWNLOADS);
            if (!parentDir.exists()) parentDir.mkdirs();
        }
        File outDir = FileUtils.getUnusedFile(new File(parentDir, base + "_dump_" + spec.id));
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Dumping " + spec.title + "...");

        AppExecutors.io().execute(() -> {
            try {
                String report = RustFastCore.dumpEngineToDir(apk, spec.id, outDir);
                if (report == null || report.startsWith("ERROR:")) {
                    report = dumpJavaFallback(apk, spec.id, outDir);
                }
                final String finalReport = report;
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    activity.refreshAllPanes();
                    showDumpResult(activity, du, spec.title, outDir, finalReport);
                });
            } catch (Throwable e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e instanceof Exception ? (Exception) e : new RuntimeException(e));
                });
            }
        });
    }

    private static String safeRelativePath(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        String norm = raw.replace('\\', '/');
        String[] parts = norm.split("/");
        StringBuilder clean = new StringBuilder();
        for (String p : parts) {
            if (p.isEmpty() || ".".equals(p)) continue;
            if ("..".equals(p)) return null;
            String s = p.replaceAll("[:*?\"<>|]", "_");
            if (clean.length() > 0) clean.append('/');
            clean.append(s);
        }
        return clean.length() == 0 ? null : clean.toString();
    }

    private static String extractPrintableStrings(File file, int minLen, int maxCount) {
        StringBuilder out = new StringBuilder();
        StringBuilder cur = new StringBuilder(128);
        int count = 0;
        long maxScan = Math.min(file.length(), 16L * 1024L * 1024L);
        long readTotal = 0;
        try (java.io.FileInputStream fis = new java.io.FileInputStream(file)) {
            byte[] buf = new byte[32768];
            int n;
            while (readTotal < maxScan && count < maxCount && (n = fis.read(buf)) != -1) {
                for (int i = 0; i < n && count < maxCount; i++) {
                    int b = buf[i] & 0xFF;
                    if (b >= 0x20 && b <= 0x7E) {
                        if (cur.length() < 180) cur.append((char) b);
                    } else {
                        if (cur.length() >= minLen) {
                            String trimmed = cur.toString().trim();
                            if (trimmed.length() >= minLen) {
                                out.append(trimmed).append('\n');
                                count++;
                            }
                        }
                        cur.setLength(0);
                    }
                }
                readTotal += n;
            }
        } catch (Exception ignored) {
        }
        return out.toString();
    }

    private static String dumpJavaFallback(File apk, String engineId, File outDir) throws Exception {
        if (!outDir.exists() && !outDir.mkdirs()) {
            throw new IllegalStateException("Cannot create output folder: " + outDir.getAbsolutePath());
        }
        StringBuilder sb = new StringBuilder();
        StringBuilder inv = new StringBuilder();
        sb.append("=== AP Manager Multi-Engine Dump (Java Fallback) ===\n");
        sb.append("Engine: ").append(engineId).append("\n");
        sb.append("Output: ").append(outDir.getAbsolutePath()).append("\n\n");
        int count = 0;
        long bytes = 0;
        try (ZipFile zf = new ZipFile(apk)) {
            for (FileHeader fh : zf.getFileHeaders()) {
                if (fh == null || fh.isDirectory() || fh.getFileName() == null) continue;
                String name = fh.getFileName();
                String nl = name.toLowerCase(Locale.ROOT);
                boolean isFlutterAsset = nl.startsWith("assets/flutter_assets/");
                if ("flutter".equals(engineId) && isFlutterAsset) {
                    inv.append(name).append('\t').append(fh.getUncompressedSize()).append("B\n");
                }
                if (nl.endsWith(".dex") || nl.endsWith(".so") || nl.endsWith(".pak")
                        || nl.endsWith(".utoc") || nl.endsWith(".ucas") || nl.endsWith(".pck")
                        || nl.endsWith(".droid") || nl.endsWith(".dmanifest") || nl.endsWith(".arcd")
                        || nl.endsWith(".rpa") || nl.endsWith(".rpy") || nl.endsWith(".rpyc")) {
                    inv.append(name).append('\t').append(fh.getUncompressedSize()).append("B\n");
                }

                boolean match = switch (engineId) {
                    case "unity_il2cpp" -> nl.endsWith("global-metadata.dat");
                    case "unity_mono", "xamarin_mono" -> nl.endsWith(".dll") || nl.endsWith(".pdb");
                    case "godot" -> nl.endsWith(".pck") || nl.endsWith(".gd") || nl.endsWith(".gdc")
                            || nl.endsWith(".tscn") || nl.endsWith(".tres") || nl.endsWith("override.cfg")
                            || nl.endsWith("project.binary");
                    case "flutter" -> nl.endsWith("assetmanifest.json") || nl.endsWith("fontmanifest.json")
                            || nl.endsWith("pubspec.yaml") || nl.endsWith("/libapp.so");
                    case "hermes" -> nl.equals("assets/index.android.bundle") || nl.endsWith(".hbc");
                    case "cocos" -> nl.endsWith(".js") || nl.endsWith(".jsc") || nl.endsWith(".lua")
                            || nl.endsWith(".luac") || nl.contains("project.json");
                    case "gamemaker" -> nl.equals("assets/game.droid");
                    case "defold" -> nl.endsWith(".dmanifest");
                    case "renpy" -> nl.endsWith(".rpy") || nl.endsWith(".rpyc");
                    case "web_hybrid" -> nl.startsWith("assets/www/") || nl.startsWith("assets/public/");
                    case "unreal" -> nl.endsWith(".pak") && fh.getUncompressedSize() <= 24L * 1024L * 1024L;
                    default -> false;
                };
                if (match && count < 120 && bytes < 64L * 1024L * 1024L && fh.getUncompressedSize() <= 32L * 1024L * 1024L) {
                    String rel = safeRelativePath(name);
                    if (rel == null) continue;
                    File dst = new File(outDir, rel);
                    File parent = dst.getParentFile();
                    if (parent != null && !parent.exists()) parent.mkdirs();
                    try (InputStream is = zf.getInputStream(fh);
                         FileOutputStream fos = new FileOutputStream(dst)) {
                        byte[] buf = new byte[32768];
                        int n;
                        while ((n = is.read(buf)) != -1) {
                            fos.write(buf, 0, n);
                            bytes += n;
                        }
                    }
                    count++;
                    sb.append("Extracted: ").append(name).append('\n');

                    if (("unity_il2cpp".equals(engineId) && nl.endsWith("global-metadata.dat"))
                            || ("hermes".equals(engineId) && (nl.equals("assets/index.android.bundle") || nl.endsWith(".hbc")))
                            || ("flutter".equals(engineId) && nl.endsWith("/libapp.so"))) {
                        String strs = extractPrintableStrings(dst, 5, 2500);
                        if (!strs.isEmpty()) {
                            File sf = new File(outDir, engineId + "_strings.txt");
                            try (FileOutputStream sfos = new FileOutputStream(sf)) {
                                byte[] sbBytes = strs.getBytes(StandardCharsets.UTF_8);
                                sfos.write(sbBytes);
                                bytes += sbBytes.length;
                                count++;
                            }
                            sb.append("Generated: ").append(sf.getName()).append('\n');
                        }
                    }
                } else if (nl.endsWith(".dex") || nl.endsWith(".so") || nl.endsWith(".pak")
                        || nl.endsWith(".utoc") || nl.endsWith(".pck") || nl.endsWith(".droid")) {
                    sb.append("Found: ").append(name).append(" (").append(fh.getUncompressedSize()).append(" bytes)\n");
                }
            }
        }
        if (inv.length() > 0) {
            String invName = "flutter".equals(engineId) ? "flutter_assets_index.txt" : "engine_inventory.txt";
            File invFile = new File(outDir, invName);
            try (FileOutputStream fos = new FileOutputStream(invFile)) {
                byte[] ib = inv.toString().getBytes(StandardCharsets.UTF_8);
                fos.write(ib);
                bytes += ib.length;
                count++;
            }
            sb.append("Generated: ").append(invName).append('\n');
        }
        if ("unity_il2cpp".equals(engineId)) {
            sb.append("\nTip: For full dump.cs + script.json, tap 'Inject Self-Dumper' inside Unity IL2CPP Dumper and run the patched app once.\n");
        }
        sb.append("\nSummary: extracted ").append(count).append(" file(s), ").append(bytes / 1024).append(" KB.");
        File reportFile = new File(outDir, engineId + "_report.txt");
        try (FileOutputStream fos = new FileOutputStream(reportFile)) {
            fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    private static void showDumpResult(MainActivity activity, DialogUtil du, String title, File outDir, String report) {
        float d = activity.getResources().getDisplayMetrics().density;
        TextView tv = new TextView(activity);
        tv.setText(report);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(11.5f);
        tv.setTextIsSelectable(true);
        int p = Math.round(14 * d);
        tv.setPadding(p, p / 2, p, p / 2);
        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);

        du.styleAlertDialog(du.getDialogBuilder()
                .setTitle("Dump Complete — " + title)
                .setView(sv)
                .setPositiveButton("Read Dump", (dlg, w) -> {
                    File readable = findBestReadableDump(outDir);
                    if (readable != null && readable.isFile()) {
                        android.content.Intent i = new android.content.Intent(
                                activity, io.github.ap_manager.ui.editor.TextEditorActivity.class)
                                .putExtra("path", readable.getAbsolutePath());
                        activity.startActivity(i);
                    } else {
                        activity.loadFolderInPane(outDir, activity.lastPaneSelected == 1, true);
                    }
                })
                .setNeutralButton("Open Folder", (dlg, w) -> {
                    activity.loadFolderInPane(outDir, activity.lastPaneSelected == 1, true);
                    Extensions.showMessage(activity, "Opened " + outDir.getName());
                })
                .setNegativeButton("Copy Path", (dlg, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("Dump Folder", outDir.getAbsolutePath()));
                    Extensions.showMessage(activity, "Copied " + outDir.getAbsolutePath());
                })
                .create());
    }

    private static File findBestReadableDump(File outDir) {
        if (outDir == null || !outDir.isDirectory()) return null;
        String[] preferred = {
                "il2cpp_offline_dump.cs",
                "godot_pck_manifest.txt",
                "flutter_dart_dump.txt",
                "hermes_readable_dump.txt",
                "unreal_readable_dump.txt",
                "gamemaker_readable_dump.txt",
                "engine_inventory.txt",
                "flutter_assets_index.txt"
        };
        for (String name : preferred) {
            File f = new File(outDir, name);
            if (f.isFile() && f.length() > 0) return f;
        }
        File[] files = outDir.listFiles();
        if (files != null) {
            for (File f : files) {
                if (f != null && f.isFile() && f.getName().endsWith("_report.txt")) return f;
            }
        }
        return null;
    }
}
