package io.github.ap_manager.feature.dex;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.text.InputType;
import android.view.View;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.tabs.TabLayout;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import io.github.ap_manager.feature.apk.ApkArchitectureFlowAnalyzer;
import io.github.ap_manager.feature.apk.ApkBloatAndCompatAnalyzer;
import io.github.ap_manager.feature.apk.ApkCompatPatcher;
import io.github.ap_manager.feature.apk.ApkPerformanceFixer;
import io.github.ap_manager.feature.apk.ApkPermissionPrivacyGuard;
import io.github.ap_manager.feature.apk.ApkSdkControlMapper;
import io.github.ap_manager.feature.apk.ApkTelemetrySanitizer;
import io.github.ap_manager.ui.common.util.DialogUtil;
import io.github.ap_manager.ui.editor.EditorSettingsActivity;
import io.github.ap_manager.ui.editor.TextEditorActivity;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.codehasan.colorpicker.extensions.Extensions;
import modder.hub.dexeditor.fragment.SettingsFragment;

/**
 * Universal Built-In Offline AI Assistant Studio (separated cleanly from Online AI / Gemini).
 *
 * <p>Works both inside APKs (DEX, Smali, Manifest, APK entries, native .so) and outside APKs
 * (any text, code, config, crash log, or folder in the file manager).</p>
 */
public final class OfflineAiStudioDialog {

    private OfflineAiStudioDialog() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil) {
        showInternal(activity, dialogUtil, null, null, null, null, null);
    }

    public static void show(MainActivity activity, DialogUtil dialogUtil, String initialCode, String fileTitle) {
        showInternal(activity, dialogUtil, initialCode, fileTitle, null, null, null);
    }

    public static void showForCode(Activity activity, DialogUtil dialogUtil, String initialCode, String fileTitle) {
        showInternal(activity, dialogUtil, initialCode, fileTitle, null, null, null);
    }

    public static void showForApk(Activity activity, DialogUtil dialogUtil, File apkFile) {
        showForFile(activity, dialogUtil, apkFile, apkFile != null ? apkFile.getName() : null, null, null);
    }

    public static void showForFile(Activity activity, DialogUtil dialogUtil, File targetFile,
                                   String fileTitle, File parentArchive, String archiveEntryPath) {
        showInternal(activity, dialogUtil, null, fileTitle, targetFile, parentArchive, archiveEntryPath);
    }

    private static void showInternal(
            Activity activity,
            DialogUtil dialogUtil,
            String initialCode,
            String fileTitle,
            File targetFile,
            File parentArchive,
            String archiveEntryPath) {
        if (activity == null || activity.isFinishing()) return;
        DialogUtil du = dialogUtil != null ? dialogUtil : new DialogUtil(activity);
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(6 * d), pad, Math.round(6 * d));

        TabLayout tabs = new TabLayout(activity);
        tabs.addTab(tabs.newTab().setText("Offline AI (Built-in)"));
        tabs.addTab(tabs.newTab().setText("50-500MB GGUF / Online"));
        root.addView(tabs);

        android.content.SharedPreferences ep = activity.getSharedPreferences("editor_prefs", Context.MODE_PRIVATE);
        EditText localEndpointEt = new EditText(activity);
        localEndpointEt.setHint("Local GGUF endpoint (e.g. http://127.0.0.1:8080/v1/chat/completions)");
        localEndpointEt.setSingleLine(true);
        localEndpointEt.setTextSize(12);
        localEndpointEt.setText(ep.getString("local_gguf_endpoint", OfflineReAiEngine.DEFAULT_LOCAL_ENDPOINT));
        localEndpointEt.setVisibility(android.view.View.GONE);
        root.addView(localEndpointEt);

        EditText input = new EditText(activity);
        input.setHint("Paste Smali, Java, ARM64 snippet, or crash stacktrace...");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setMinLines(3);
        input.setMaxLines(6);
        input.setTypeface(Typeface.MONOSPACE);
        input.setTextSize(12);
        root.addView(input);

        EditText questionInput = new EditText(activity);
        questionInput.setHint("Ask about code or APK (e.g. find location, tracking, urls, billing, VerifyError)...");
        questionInput.setSingleLine(true);
        questionInput.setTextSize(12.5f);
        root.addView(questionInput);

        LinearLayout actionsRow = new LinearLayout(activity);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnExplain = new MaterialButton(activity);
        btnExplain.setText("Ask AI");
        btnExplain.setTextSize(11.5f);
        MaterialButton btnPickApk = new MaterialButton(activity);
        btnPickApk.setText("Pick File/APK");
        btnPickApk.setTextSize(11f);
        MaterialButton btnLoopback = new MaterialButton(activity);
        btnLoopback.setText("127.0.0.1 GGUF");
        btnLoopback.setTextSize(11.5f);
        LinearLayout.LayoutParams lpBtn = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lpBtn.setMarginEnd(Math.round(4 * d));
        btnExplain.setLayoutParams(lpBtn);
        LinearLayout.LayoutParams lpMid = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.9f);
        lpMid.setMarginEnd(Math.round(4 * d));
        btnPickApk.setLayoutParams(lpMid);
        btnLoopback.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.1f));
        actionsRow.addView(btnExplain);
        actionsRow.addView(btnPickApk);
        actionsRow.addView(btnLoopback);
        root.addView(actionsRow);

        final File[] activeFileRef = { targetFile };
        final File[] activeArchiveRef = { parentArchive };
        final String[] activeEntryRef = { archiveEntryPath };
        final boolean[] fullTextEditableRef = { false };

        HorizontalScrollView quickScroll = new HorizontalScrollView(activity);
        quickScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout quickRow = new LinearLayout(activity);
        quickRow.setOrientation(LinearLayout.HORIZONTAL);
        quickScroll.addView(quickRow);
        quickScroll.setVisibility(View.GONE);
        root.addView(quickScroll);

        Runnable refreshQuickActions = () -> {
            quickRow.removeAllViews();
            File f = activeFileRef[0];
            String qTxt = questionInput.getText() != null ? questionInput.getText().toString().trim() : "";
            String rec = OfflineReAiEngine.detectRecommendedSafeAction(qTxt);

            if (f != null && f.isFile() && f.getName().toLowerCase(Locale.ROOT).endsWith(".apk")
                    && activity instanceof MainActivity ma) {
                quickScroll.setVisibility(View.VISIBLE);
                if (!rec.isEmpty()) {
                    addQuickChip(activity, quickRow, labelForAction(rec),
                            () -> launchSafeApkTool(ma, du, f, rec));
                }
                addQuickChip(activity, quickRow, "Perf Fix",
                        () -> ApkPerformanceFixer.show(ma, du, f));
                addQuickChip(activity, quickRow, "Compat Patch",
                        () -> ApkCompatPatcher.show(ma, du, f));
                addQuickChip(activity, quickRow, "Flow Map",
                        () -> ApkArchitectureFlowAnalyzer.show(ma, du, f));
                addQuickChip(activity, quickRow, "SDK Map",
                        () -> ApkSdkControlMapper.show(ma, du, f));
                addQuickChip(activity, quickRow, "Privacy Guard",
                        () -> ApkPermissionPrivacyGuard.show(ma, du, f));
                addQuickChip(activity, quickRow, "Telemetry Clean",
                        () -> ApkTelemetrySanitizer.show(ma, du, f));
                addQuickChip(activity, quickRow, "16KB Audit",
                        () -> ApkBloatAndCompatAnalyzer.show(ma, du, f));
            } else if (f != null && f.isFile() && !isBinaryExt(f.getName()) && !f.isDirectory()) {
                quickScroll.setVisibility(View.VISIBLE);
                addQuickChip(activity, quickRow, "Open in Editor", () -> {
                    Intent edIntent = new Intent(activity, TextEditorActivity.class)
                            .putExtra("path", f.getAbsolutePath());
                    if (activeArchiveRef[0] != null && activeEntryRef[0] != null) {
                        edIntent.putExtra("zf", activeArchiveRef[0].getAbsolutePath())
                                .putExtra("zipEntryPath", activeEntryRef[0]);
                    }
                    activity.startActivity(edIntent);
                });
                if (fullTextEditableRef[0] && activeArchiveRef[0] == null && f.canWrite()) {
                    addQuickChip(activity, quickRow, "Save Edited Text", () -> {
                        String updated = input.getText() != null ? input.getText().toString() : "";
                        new com.google.android.material.dialog.MaterialAlertDialogBuilder(activity)
                                .setTitle("Save File Changes")
                                .setMessage("Write changes to `" + f.getName() + "`?")
                                .setPositiveButton("Save", (dlg, w) -> AppExecutors.io().execute(() -> {
                                    try (FileOutputStream fos = new FileOutputStream(f, false)) {
                                        fos.write(updated.getBytes(StandardCharsets.UTF_8));
                                        AppExecutors.runOnUiIfAlive(activity, () ->
                                                Extensions.showMessage(activity, "Saved " + f.getName()));
                                    } catch (Exception ex) {
                                        AppExecutors.runOnUiIfAlive(activity, () ->
                                                Extensions.showMessage(activity, "Save failed: " + ex.getMessage()));
                                    }
                                }))
                                .setNegativeButton(android.R.string.cancel, null)
                                .show();
                    });
                }
            } else {
                quickScroll.setVisibility(View.GONE);
            }
        };

        TextView outputTv = new TextView(activity);
        outputTv.setTypeface(Typeface.MONOSPACE);
        outputTv.setTextSize(12);
        outputTv.setTextIsSelectable(true);
        outputTv.setPadding(0, Math.round(8 * d), 0, Math.round(8 * d));

        ScrollView sv = new ScrollView(activity);
        sv.addView(outputTv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(280 * d)));

        if (targetFile != null && targetFile.exists()) {
            boolean isBinaryOrHuge = targetFile.isDirectory()
                    || targetFile.length() > 128L * 1024L
                    || isBinaryExt(targetFile.getName());
            if (isBinaryOrHuge) {
                input.setText(targetFile.getAbsolutePath());
            }
            outputTv.setText("Analyzing `" + targetFile.getName() + "` offline...");
            AppExecutors.cpu().execute(() -> {
                String preview = isBinaryOrHuge ? null : OfflineReAiEngine.readBoundedTextFile(targetFile, 65536);
                String initialOut = OfflineReAiEngine.explainAnyFileOffline(
                        targetFile, "", parentArchive, archiveEntryPath);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    fullTextEditableRef[0] = preview != null && preview.length() <= 8000 && targetFile.length() <= 8000;
                    if (preview != null && !preview.isEmpty()) {
                        input.setText(OfflineReAiEngine.sliceFocusedContext(preview, 8000));
                    }
                    outputTv.setText(initialOut);
                    refreshQuickActions.run();
                    sv.post(() -> sv.fullScroll(View.FOCUS_UP));
                });
            });
        } else if (initialCode != null && !initialCode.trim().isEmpty()) {
            input.setText(OfflineReAiEngine.sliceFocusedContext(initialCode, 8000));
            outputTv.setText(OfflineReAiEngine.explainCodeAndEditSafety(initialCode, fileTitle));
        } else {
            outputTv.setText(OfflineReAiEngine.explainCodeAndEditSafety(
                    ".method checkExample()V\n    const-string v0, \"Example\"\n    return-void\n.end method",
                    "Example.smali"));
        }

        btnExplain.setOnClickListener(v -> {
            String src = input.getText() != null ? input.getText().toString() : "";
            String q = questionInput.getText() != null ? questionInput.getText().toString().trim() : "";
            outputTv.setText("Analyzing offline...");
            AppExecutors.cpu().execute(() -> {
                String ans;
                File newActiveFile = null;
                String trimmed = src.trim();
                if (trimmed.length() < 512 && !trimmed.contains("\n") && new File(trimmed).exists()) {
                    File pathFile = new File(trimmed);
                    newActiveFile = pathFile;
                    ans = OfflineReAiEngine.explainAnyFileOffline(
                            pathFile, q, activeArchiveRef[0], activeEntryRef[0]);
                } else if (q.isEmpty()) {
                    ans = OfflineReAiEngine.diagnoseOfflineInput(src);
                } else {
                    ans = OfflineReAiEngine.answerOfflineQuestion(q, src);
                    if (activeArchiveRef[0] != null && activeArchiveRef[0].isFile()
                            && activeArchiveRef[0].getName().toLowerCase(Locale.ROOT).endsWith(".apk")) {
                        ans = ans + "\n\n---\n\n" + OfflineReAiEngine.answerApkQuestionOffline(activeArchiveRef[0], q);
                    }
                }
                final File resolvedFile = newActiveFile;
                final String finalAns = ans;
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    if (resolvedFile != null) activeFileRef[0] = resolvedFile;
                    outputTv.setText(finalAns);
                    refreshQuickActions.run();
                    sv.post(() -> sv.fullScroll(View.FOCUS_UP));
                });
            });
        });

        btnPickApk.setOnClickListener(v -> {
            List<File> candidates = new ArrayList<>();
            List<File> dirs = new ArrayList<>();
            if (activity instanceof MainActivity ma) {
                if (ma.pane1Folder != null) dirs.add(ma.pane1Folder);
                if (ma.pane2Folder != null) dirs.add(ma.pane2Folder);
            } else if (activeFileRef[0] != null && activeFileRef[0].getParentFile() != null) {
                dirs.add(activeFileRef[0].getParentFile());
            }
            for (File dir : dirs) {
                if (dir == null || !dir.isDirectory()) continue;
                File[] files = dir.listFiles();
                if (files == null) continue;
                for (File f : files) {
                    if (f != null && f.isFile() && f.getName().toLowerCase(Locale.ROOT).endsWith(".apk")) {
                        if (!candidates.contains(f)) candidates.add(f);
                    }
                }
            }
            for (File dir : dirs) {
                if (dir == null || !dir.isDirectory()) continue;
                File[] files = dir.listFiles();
                if (files == null) continue;
                for (File f : files) {
                    if (f != null && f.isFile() && !f.getName().toLowerCase(Locale.ROOT).endsWith(".apk")) {
                        if (!candidates.contains(f) && candidates.size() < 60) candidates.add(f);
                    }
                }
            }
            if (candidates.isEmpty()) {
                Extensions.showMessage(activity, "No files found in current folders");
                return;
            }
            String[] names = new String[candidates.size()];
            for (int i = 0; i < candidates.size(); i++) names[i] = candidates.get(i).getName();
            new com.google.android.material.dialog.MaterialAlertDialogBuilder(activity)
                    .setTitle("Select File / APK for Offline AI")
                    .setItems(names, (dlg, which) -> {
                        File chosen = candidates.get(which);
                        activeFileRef[0] = chosen;
                        activeArchiveRef[0] = null;
                        activeEntryRef[0] = null;
                        boolean bin = isBinaryExt(chosen.getName()) || chosen.length() > 128L * 1024L;
                        if (bin) input.setText(chosen.getAbsolutePath());
                        outputTv.setText("Analyzing `" + chosen.getName() + "` offline...");
                        String q = questionInput.getText() != null ? questionInput.getText().toString().trim() : "";
                        AppExecutors.cpu().execute(() -> {
                            String preview = bin ? null : OfflineReAiEngine.readBoundedTextFile(chosen, 65536);
                            String res = OfflineReAiEngine.explainAnyFileOffline(chosen, q, null, null);
                            AppExecutors.runOnUiIfAlive(activity, () -> {
                                fullTextEditableRef[0] = preview != null && preview.length() <= 8000 && chosen.length() <= 8000;
                                if (preview != null && !preview.isEmpty()) {
                                    input.setText(OfflineReAiEngine.sliceFocusedContext(preview, 8000));
                                }
                                outputTv.setText(res);
                                refreshQuickActions.run();
                                sv.post(() -> sv.fullScroll(View.FOCUS_UP));
                            });
                        });
                    })
                    .show();
        });

        btnLoopback.setOnClickListener(v -> {
            String rawSrc = input.getText() != null ? input.getText().toString() : "";
            String q = questionInput.getText() != null ? questionInput.getText().toString().trim() : "";
            String endpoint = localEndpointEt.getText() != null && !localEndpointEt.getText().toString().trim().isEmpty()
                    ? localEndpointEt.getText().toString().trim()
                    : OfflineReAiEngine.DEFAULT_LOCAL_ENDPOINT;
            ep.edit().putString("local_gguf_endpoint", endpoint).apply();
            outputTv.setText("Querying local GGUF endpoint (" + endpoint + ")...");
            String prompt = q.isEmpty()
                    ? "Analyze this Android code, APK summary, or crash log cleanly: explain its controller flow, flags, SDKs, or crash root cause."
                    : q;
            AppExecutors.io().execute(() -> {
                String trimmed = rawSrc.trim();
                String contextForLlm = (trimmed.length() < 512 && !trimmed.contains("\n") && new File(trimmed).exists())
                        ? OfflineReAiEngine.explainAnyFileOffline(new File(trimmed), q, activeArchiveRef[0], activeEntryRef[0])
                        : rawSrc;
                try {
                    String ans = OfflineReAiEngine.askLocalLoopbackLlm(endpoint, prompt, contextForLlm);
                    AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(ans));
                } catch (Exception e) {
                    String fallback = OfflineReAiEngine.answerOfflineQuestion(q, rawSrc);
                    AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(
                            "Local 127.0.0.1 GGUF server not running (" + e.getMessage() + ").\n\n"
                                    + "--- Built-In Smart Offline Fallback ---\n" + fallback));
                }
            });
        });

        tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override
            public void onTabSelected(TabLayout.Tab tab) {
                if (tab.getPosition() == 0) {
                    actionsRow.setVisibility(View.VISIBLE);
                    input.setVisibility(View.VISIBLE);
                    questionInput.setVisibility(View.VISIBLE);
                    localEndpointEt.setVisibility(View.GONE);
                    refreshQuickActions.run();
                    String src = input.getText() != null ? input.getText().toString() : "";
                    if (!src.trim().isEmpty()) {
                        outputTv.setText("Analyzing offline...");
                        AppExecutors.cpu().execute(() -> {
                            String trimmed = src.trim();
                            String out = (trimmed.length() < 512 && !trimmed.contains("\n") && new File(trimmed).exists())
                                    ? OfflineReAiEngine.explainAnyFileOffline(new File(trimmed), "", activeArchiveRef[0], activeEntryRef[0])
                                    : OfflineReAiEngine.diagnoseOfflineInput(src);
                            AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(out));
                        });
                    }
                } else {
                    actionsRow.setVisibility(View.GONE);
                    quickScroll.setVisibility(View.GONE);
                    input.setVisibility(View.GONE);
                    questionInput.setVisibility(View.GONE);
                    localEndpointEt.setVisibility(View.VISIBLE);
                    String endpoint = localEndpointEt.getText() != null ? localEndpointEt.getText().toString().trim()
                            : OfflineReAiEngine.DEFAULT_LOCAL_ENDPOINT;
                    ep.edit().putString("local_gguf_endpoint", endpoint).apply();
                    String key = SettingsFragment.getChatGptApiKey(activity);
                    String model = SettingsFragment.getGeminiModel(activity);
                    outputTv.setText("=== Local 50-500 MB GGUF & AI Setup ===\n\n"
                            + "1. Built-In Offline AI (Tab 0 - 0 MB APK bloat):\n"
                            + "   - Maps Billing/Ad/RASP SDKs, SharedPrefs/Intent flags, VerifyError/LinkageError/SecurityException crashes & ARM64 opcodes.\n\n"
                            + "2. External 50-500 MB GGUF Model (Recommended for Deep Offline Chat):\n"
                            + "   - Best under 500 MB: Qwen2.5-Coder-0.5B-Instruct-Q4_K_M.gguf (~390 MB) or SmolLM2-360M-Instruct-Q4_K_M.gguf (~260 MB).\n"
                            + "   - Run in Termux: ./llama-server -m qwen2.5-coder-0.5b-q4_k_m.gguf -c 2048 --port 8080\n"
                            + "   - Then return to Tab 0 and tap 'Ask 127.0.0.1 GGUF' (saves endpoint automatically).\n\n"
                            + "3. Online Multi-API AI (Gemini / OpenAI / Groq / OpenRouter):\n"
                            + "   - Current Key: " + (key == null || key.trim().isEmpty() ? "(Not set)" : "(Configured)") + "\n"
                            + "   - Default Gemini Model: " + model + "\n"
                            + "   - Tap 'Editor AI Settings' below to configure API key.");
                }
            }
            @Override public void onTabUnselected(TabLayout.Tab tab) {}
            @Override public void onTabReselected(TabLayout.Tab tab) {}
        });

        String dialogTitle = (fileTitle != null && !fileTitle.trim().isEmpty())
                ? "Offline AI — " + fileTitle.trim()
                : (targetFile != null ? "Offline AI — " + targetFile.getName() : "Offline AI Studio");

        du.styleAlertDialog(du.getDialogBuilder()
                .setTitle(dialogTitle)
                .setView(root)
                .setNeutralButton("Editor AI Settings", (dlg, w) ->
                        activity.startActivity(new Intent(activity, EditorSettingsActivity.class)))
                .setNegativeButton("Copy Output", (dlg, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("Offline AI Output", outputTv.getText()));
                    Extensions.showMessage(activity, "Copied Offline AI output");
                })
                .setPositiveButton(android.R.string.ok, null)
                .show());
    }

    private static void addQuickChip(Activity activity, LinearLayout row, String label, Runnable action) {
        MaterialButton chip = new MaterialButton(activity);
        chip.setText(label);
        chip.setTextSize(10.5f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMarginEnd(Math.round(6 * activity.getResources().getDisplayMetrics().density));
        chip.setLayoutParams(lp);
        chip.setOnClickListener(v -> action.run());
        row.addView(chip);
    }

    private static String labelForAction(String actionId) {
        return switch (actionId) {
            case "COMPAT_PATCH" -> "Recommended: Compat Patch";
            case "PERF_FIX" -> "Recommended: Perf Fix";
            case "TELEMETRY_CLEAN" -> "Recommended: Telemetry";
            case "PRIVACY_GUARD" -> "Recommended: Privacy Guard";
            case "APK_FLOW" -> "Recommended: Flow Map";
            case "BLOAT_16KB" -> "Recommended: 16KB Audit";
            case "SDK_MAP" -> "Recommended: SDK Map";
            default -> "Run Tool";
        };
    }

    private static void launchSafeApkTool(MainActivity ma, DialogUtil du, File apk, String actionId) {
        switch (actionId) {
            case "COMPAT_PATCH" -> ApkCompatPatcher.show(ma, du, apk);
            case "PERF_FIX" -> ApkPerformanceFixer.show(ma, du, apk);
            case "TELEMETRY_CLEAN" -> ApkTelemetrySanitizer.show(ma, du, apk);
            case "PRIVACY_GUARD" -> ApkPermissionPrivacyGuard.show(ma, du, apk);
            case "APK_FLOW" -> ApkArchitectureFlowAnalyzer.show(ma, du, apk);
            case "BLOAT_16KB" -> ApkBloatAndCompatAnalyzer.show(ma, du, apk);
            case "SDK_MAP" -> ApkSdkControlMapper.show(ma, du, apk);
            default -> ApkPerformanceFixer.show(ma, du, apk);
        }
    }

    private static boolean isBinaryExt(String name) {
        if (name == null) return false;
        String l = name.toLowerCase(Locale.ROOT);
        return l.endsWith(".apk") || l.endsWith(".apks") || l.endsWith(".xapk")
                || l.endsWith(".dex") || l.endsWith(".so") || l.endsWith(".arsc")
                || l.endsWith(".zip") || l.endsWith(".jar");
    }
}
