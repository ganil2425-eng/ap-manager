package io.github.abdurazaaqmohammed.feature.dex;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.text.InputType;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.tabs.TabLayout;

import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.editor.EditorSettingsActivity;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.codehasan.colorpicker.extensions.Extensions;
import modder.hub.dexeditor.fragment.SettingsFragment;

/**
 * Dedicated Built-In Offline AI Assistant Studio (separated cleanly from Online AI / Gemini).
 *
 * <p>Provides zero-network Smali/Java analysis, crash/VerifyError diagnosis, register
 * calculation, and optional loopback ({@code 127.0.0.1}) GGUF/llama.cpp chat on one tab,
 * while keeping Online AI configuration separate on the second tab.</p>
 */
public final class OfflineAiStudioDialog {

    private OfflineAiStudioDialog() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil) {
        if (activity == null) return;
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(6 * d), pad, Math.round(6 * d));

        TabLayout tabs = new TabLayout(activity);
        tabs.addTab(tabs.newTab().setText("Offline AI (Built-in)"));
        tabs.addTab(tabs.newTab().setText("Local LLM / Online Setup"));
        root.addView(tabs);

        EditText input = new EditText(activity);
        input.setHint("Paste Smali, Java, ARM64 snippet, or crash stacktrace...");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        input.setMinLines(3);
        input.setMaxLines(6);
        input.setTypeface(Typeface.MONOSPACE);
        input.setTextSize(12);
        root.addView(input);

        LinearLayout actionsRow = new LinearLayout(activity);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnExplain = new MaterialButton(activity);
        btnExplain.setText("Analyze Offline");
        btnExplain.setTextSize(12);
        MaterialButton btnLoopback = new MaterialButton(activity);
        btnLoopback.setText("Ask 127.0.0.1 GGUF");
        btnLoopback.setTextSize(12);
        LinearLayout.LayoutParams lpBtn = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lpBtn.setMarginEnd(Math.round(6 * d));
        btnExplain.setLayoutParams(lpBtn);
        btnLoopback.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        actionsRow.addView(btnExplain);
        actionsRow.addView(btnLoopback);
        root.addView(actionsRow);

        TextView outputTv = new TextView(activity);
        outputTv.setTypeface(Typeface.MONOSPACE);
        outputTv.setTextSize(12);
        outputTv.setTextIsSelectable(true);
        outputTv.setPadding(0, Math.round(8 * d), 0, Math.round(8 * d));
        outputTv.setText(OfflineReAiEngine.diagnoseOfflineInput(
                ".method checkExample()V\n    const-string v0, \"Example\"\n    return-void\n.end method"));

        ScrollView sv = new ScrollView(activity);
        sv.addView(outputTv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(280 * d)));

        btnExplain.setOnClickListener(v -> {
            String src = input.getText() != null ? input.getText().toString() : "";
            outputTv.setText(OfflineReAiEngine.diagnoseOfflineInput(src));
        });

        btnLoopback.setOnClickListener(v -> {
            String src = input.getText() != null ? input.getText().toString() : "";
            outputTv.setText("Querying loopback 127.0.0.1 GGUF endpoint...");
            AppExecutors.io().execute(() -> {
                try {
                    String ans = OfflineReAiEngine.askLocalLoopbackLlm(
                            OfflineReAiEngine.DEFAULT_LOCAL_ENDPOINT,
                            "Explain what this Android code or error means and how to fix compatibility/stability issues.",
                            src);
                    AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(ans));
                } catch (Exception e) {
                    AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(
                            "Local 127.0.0.1 LLM not running (" + e.getMessage() + ").\n\n"
                                    + "--- Built-In Offline Fallback ---\n"
                                    + OfflineReAiEngine.diagnoseOfflineInput(src)));
                }
            });
        });

        tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override
            public void onTabSelected(TabLayout.Tab tab) {
                if (tab.getPosition() == 0) {
                    actionsRow.setVisibility(android.view.View.VISIBLE);
                    input.setVisibility(android.view.View.VISIBLE);
                    String src = input.getText() != null ? input.getText().toString() : "";
                    if (!src.trim().isEmpty()) {
                        outputTv.setText(OfflineReAiEngine.diagnoseOfflineInput(src));
                    }
                } else {
                    actionsRow.setVisibility(android.view.View.GONE);
                    input.setVisibility(android.view.View.GONE);
                    String key = SettingsFragment.getChatGptApiKey(activity);
                    String model = SettingsFragment.getGeminiModel(activity);
                    outputTv.setText("=== AI Engine Separation ===\n\n"
                            + "1. Built-In Offline AI (Tab 0):\n"
                            + "   - 0 MB RAM overhead, works completely without internet.\n"
                            + "   - Diagnoses VerifyError, UnsatisfiedLinkError, LinkageError, manifest errors, Smali/Java methods & register availability.\n\n"
                            + "2. Local Device GGUF Server:\n"
                            + "   - Connect Termux/llama.cpp server on http://127.0.0.1:8080/v1/chat/completions cleanly.\n\n"
                            + "3. Online AI (Gemini API - Separate):\n"
                            + "   - Current Key: " + (key == null || key.trim().isEmpty() ? "(Not set)" : "(Configured)") + "\n"
                            + "   - Model: " + model + "\n"
                            + "   - Open Editor Settings to edit Gemini API key.");
                }
            }
            @Override public void onTabUnselected(TabLayout.Tab tab) {}
            @Override public void onTabReselected(TabLayout.Tab tab) {}
        });

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("Offline AI Studio")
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
}
