package io.github.ap_manager.feature.apk.nativelib;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.apmanager.app.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.File;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.github.ap_manager.feature.arm64.Arm64DisassemblerActivity;
import io.github.ap_manager.ui.editor.FilePickerDialog;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.nativecore.RustFastCore;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Pure-Java ELF (.so / native binary) Inspector UI:
 * inspects machine arch, 16 KB PT_LOAD page alignment, Build-ID, DT_NEEDED libs,
 * Java_* JNI & exported symbols, ELF sections, and .rodata printable strings.
 */
public final class NativeElfInspectorDialog {

    private static final class ElfReport {
        String header = "";
        final List<String> jniSymbols = new ArrayList<>();
        final List<String> exportSymbols = new ArrayList<>();
        final List<String> sections = new ArrayList<>();
        final List<String> strings = new ArrayList<>();
    }

    private NativeElfInspectorDialog() {}

    public static void showPicker(AppCompatActivity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        FilePickerDialog.Properties props = new FilePickerDialog.Properties();
        props.selection_mode = FilePickerDialog.SINGLE_MODE;
        props.selection_type = FilePickerDialog.FILE_SELECT;
        props.extensions = new String[]{"so", ".so", "elf", ".elf"};
        FilePickerDialog picker = new FilePickerDialog(activity, props);
        picker.setTitle("Pick Native .so / ELF Binary");
        picker.setDialogSelectionListener(files -> {
            if (files == null || files.length == 0) return;
            File f = new File(files[0]);
            if (f.isFile()) show(activity, f);
        });
        picker.show();
    }

    public static void show(AppCompatActivity activity, File elfFile) {
        if (activity == null || elfFile == null || !elfFile.isFile()) return;
        Extensions.showMessage(activity, "Inspecting " + elfFile.getName() + "...");
        AppExecutors.io().execute(() -> {
            try {
                ElfReport report = inspect(elfFile);
                AppExecutors.runOnUiIfAlive(activity, () -> showDialog(activity, elfFile, report));
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () ->
                        Extensions.showMessage(activity, "ELF error: " + e.getMessage()));
            }
        });
    }

    private static ElfReport inspect(File file) throws Exception {
        String nativeRaw = RustFastCore.inspectElfRaw(file, 400, 350);
        if (nativeRaw != null && !nativeRaw.isEmpty()) {
            ElfReport fast = parseNativeReport(nativeRaw);
            if (fast != null) return fast;
        }
        ElfReport r = new ElfReport();
        try (RandomAccessFile raf = new RandomAccessFile(file, "r");
             ElfParser p = new ElfParser(raf)) {
            ElfParser.Section[] secs = p.sections();
            ElfParser.ProgramHeader[] segs = p.segments();
            Map<String, String> dyn = p.dynamicInfo();
            String buildId = p.buildId();
            String expHash = p.exportHash();

            long minAlign = Long.MAX_VALUE;
            int loadCount = 0;
            for (ElfParser.ProgramHeader ph : segs) {
                if (ph.type == 1) {
                    loadCount++;
                    if (ph.align > 0 && ph.align < minAlign) minAlign = ph.align;
                }
            }
            String alignStr = loadCount == 0 ? "No PT_LOAD"
                    : minAlign >= 16384L ? "PASS (" + minAlign + " B >= 16 KB)"
                    : "LEGACY (" + minAlign + " B < 16 KB)";

            r.header = "File:       " + file.getName() + " (" + file.length() + " B)\n"
                    + "Arch:       " + ElfParser.machineName(p.machine) + (p.is64 ? " (ELF64)" : " (ELF32)") + "\n"
                    + "Entry VA:   0x" + Long.toHexString(p.entry) + "\n"
                    + "16KB Align: " + alignStr + "\n"
                    + "Build-ID:   " + buildId + "\n"
                    + "ExportHash: " + expHash + "\n"
                    + "SONAME:     " + dyn.getOrDefault("soname", "(none)") + "\n"
                    + "DT_NEEDED:  " + dyn.getOrDefault("needed", "(none)") + "\n";

            for (ElfParser.Section s : secs) {
                if (s.name == null || s.name.isEmpty()) continue;
                r.sections.add(String.format(Locale.ROOT, "%-18s %s off=0x%x va=0x%x size=%d",
                        s.name, s.flagsToString(), s.offset, s.addr, s.size));
            }

            List<ElfParser.Symbol> syms = p.symbols(".dynsym");
            if (syms.isEmpty()) syms = p.symbols(".symtab");
            for (ElfParser.Symbol sym : syms) {
                if (sym.name == null || sym.name.isEmpty()) continue;
                if (sym.name.startsWith("Java_") && r.jniSymbols.size() < 400) {
                    r.jniSymbols.add(sym.name + " @ 0x" + Long.toHexString(sym.value));
                }
                if (sym.shndx != 0 && (sym.bind == 1 || sym.bind == 2) && r.exportSymbols.size() < 500) {
                    r.exportSymbols.add(sym.typeName() + " " + sym.name + " @ 0x" + Long.toHexString(sym.value));
                }
            }

            List<String[]> roStrings = p.strings(".rodata", 5, 350);
            for (String[] row : roStrings) {
                r.strings.add("0x" + row[0] + ": " + row[1]);
            }
        }
        return r;
    }

    private static ElfReport parseNativeReport(String raw) {
        ElfReport r = new ElfReport();
        int mode = 0; // 1=header, 2=jni, 3=exports, 4=sections, 5=strings
        StringBuilder hdr = new StringBuilder();
        for (String line : raw.split("\n")) {
            switch (line) {
                case "HEADER": mode = 1; continue;
                case "---JNI---": mode = 2; continue;
                case "---EXPORTS---": mode = 3; continue;
                case "---SECTIONS---": mode = 4; continue;
                case "---STRINGS---": mode = 5; continue;
                default: break;
            }
            if (line.isEmpty()) continue;
            switch (mode) {
                case 1: hdr.append(line).append('\n'); break;
                case 2: r.jniSymbols.add(line); break;
                case 3: r.exportSymbols.add(line); break;
                case 4: r.sections.add(line); break;
                case 5: r.strings.add(line); break;
                default: break;
            }
        }
        r.header = hdr.toString();
        return r.header.isEmpty() ? null : r;
    }

    private static void showDialog(AppCompatActivity activity, File file, ElfReport r) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText filterEt = new EditText(activity);
        filterEt.setHint("Filter Java_ JNI, symbol, section, string...");
        filterEt.setSingleLine(true);
        root.addView(filterEt);

        HorizontalScrollView hsv = new HorizontalScrollView(activity);
        LinearLayout chips = new LinearLayout(activity);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        chips.setPadding(0, Math.round(4 * d), 0, Math.round(6 * d));
        hsv.addView(chips);
        root.addView(hsv);

        TextView tv = new TextView(activity);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(11.5f);
        tv.setTextIsSelectable(true);
        ScrollView sv = new ScrollView(activity);
        sv.addView(tv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(380 * d)));

        final int[] tab = {0};
        Runnable refresh = () -> {
            String full = buildText(r, tab[0]);
            String q = filterEt.getText().toString().trim().toLowerCase(Locale.ROOT);
            if (q.isEmpty()) {
                tv.setText(full);
                return;
            }
            StringBuilder out = new StringBuilder();
            for (String line : full.split("\n")) {
                if (line.startsWith("===") || line.toLowerCase(Locale.ROOT).contains(q)) {
                    out.append(line).append('\n');
                }
            }
            tv.setText(out.toString());
        };

        String[] labels = {
                "All",
                "JNI (" + r.jniSymbols.size() + ")",
                "Exports (" + r.exportSymbols.size() + ")",
                "Sections (" + r.sections.size() + ")",
                "Strings (" + r.strings.size() + ")"
        };
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            Button b = new Button(activity, null, android.R.attr.buttonStyleSmall);
            b.setText(labels[i]);
            b.setAllCaps(false);
            b.setOnClickListener(v -> {
                tab[0] = idx;
                refresh.run();
            });
            chips.addView(b);
        }

        filterEt.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { refresh.run(); }
        });
        refresh.run();

        String allText = buildText(r, 0);
        new MaterialAlertDialogBuilder(activity)
                .setTitle("ELF Native Inspector: " + file.getName())
                .setView(root)
                .setPositiveButton("Disassemble", (dlg, w) -> {
                    Intent i = new Intent(activity, Arm64DisassemblerActivity.class)
                            .putExtra(Arm64DisassemblerActivity.EXTRA_SO_PATH, file.getAbsolutePath())
                            .putExtra(Arm64DisassemblerActivity.EXTRA_ORIGINAL_PATH, file.getAbsolutePath());
                    activity.startActivity(i);
                })
                .setNeutralButton(android.R.string.copy, (dlg, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("ELF Inspection", allText));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                })
                .setNegativeButton(android.R.string.ok, null)
                .show();
    }

    private static String buildText(ElfReport r, int tab) {
        StringBuilder sb = new StringBuilder("=== ELF HEADER & DEPENDENCIES ===\n");
        sb.append(r.header).append('\n');
        if (tab == 0 || tab == 1) appendList(sb, "JNI Native Bindings (Java_*)", r.jniSymbols);
        if (tab == 0 || tab == 2) appendList(sb, "Exported Dynamic Symbols", r.exportSymbols);
        if (tab == 0 || tab == 3) appendList(sb, "ELF Sections", r.sections);
        if (tab == 0 || tab == 4) appendList(sb, ".rodata Strings", r.strings);
        return sb.toString();
    }

    private static void appendList(StringBuilder sb, String title, List<String> list) {
        sb.append("=== ").append(title).append(" (").append(list.size()).append(") ===\n");
        if (list.isEmpty()) {
            sb.append("  (none)\n\n");
            return;
        }
        for (String s : list) sb.append("  • ").append(s).append('\n');
        sb.append('\n');
    }
}
