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
        questionInput.setHint("Ask a question (e.g. What flags control UI / fix VerifyError?)...");
        questionInput.setSingleLine(true);
        questionInput.setTextSize(12.5f);
        root.addView(questionInput);

        LinearLayout actionsRow = new LinearLayout(activity);
        actionsRow.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnExplain = new MaterialButton(activity);
        btnExplain.setText("Ask Offline AI");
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
            String q = questionInput.getText() != null ? questionInput.getText().toString().trim() : "";
            outputTv.setText(q.isEmpty()
                    ? OfflineReAiEngine.diagnoseOfflineInput(src)
                    : OfflineReAiEngine.answerOfflineQuestion(q, src));
        });

        btnLoopback.setOnClickListener(v -> {
            String src = input.getText() != null ? input.getText().toString() : "";
            String q = questionInput.getText() != null ? questionInput.getText().toString().trim() : "";
            String endpoint = localEndpointEt.getText() != null && !localEndpointEt.getText().toString().trim().isEmpty()
                    ? localEndpointEt.getText().toString().trim()
                    : OfflineReAiEngine.DEFAULT_LOCAL_ENDPOINT;
            ep.edit().putString("local_gguf_endpoint", endpoint).apply();
            outputTv.setText("Querying local GGUF endpoint (" + endpoint + ")...");
            String prompt = q.isEmpty()
                    ? "Analyze this Android Smali/Java/crash log cleanly: explain its controller flow, flags, SDKs, or crash root cause."
                    : q;
            AppExecutors.io().execute(() -> {
                try {
                    String ans = OfflineReAiEngine.askLocalLoopbackLlm(endpoint, prompt, src);
                    AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(ans));
                } catch (Exception e) {
                    AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(
                            "Local 127.0.0.1 GGUF server not running (" + e.getMessage() + ").\n\n"
                                    + "--- Built-In Smart Offline Fallback ---\n"
                                    + (q.isEmpty() ? OfflineReAiEngine.diagnoseOfflineInput(src)
                                    : OfflineReAiEngine.answerOfflineQuestion(q, src))));
                }
            });
        });

        tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override
            public void onTabSelected(TabLayout.Tab tab) {
                if (tab.getPosition() == 0) {
                    actionsRow.setVisibility(android.view.View.VISIBLE);
                    input.setVisibility(android.view.View.VISIBLE);
                    questionInput.setVisibility(android.view.View.VISIBLE);
                    localEndpointEt.setVisibility(android.view.View.GONE);
                    String src = input.getText() != null ? input.getText().toString() : "";
                    if (!src.trim().isEmpty()) {
                        outputTv.setText(OfflineReAiEngine.diagnoseOfflineInput(src));
                    }
                } else {
                    actionsRow.setVisibility(android.view.View.GONE);
                    input.setVisibility(android.view.View.GONE);
                    questionInput.setVisibility(android.view.View.GONE);
                    localEndpointEt.setVisibility(android.view.View.VISIBLE);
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
