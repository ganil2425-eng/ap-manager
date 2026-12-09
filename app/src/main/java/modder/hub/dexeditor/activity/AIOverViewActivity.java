/*
 * Dex-Editor-Android an Advanced Dex Editor for Android
 * Copyright 2024-26, developer-krushna
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *     * Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above
 * copyright notice, this list of conditions and the following disclaimer
 * in the documentation and/or other materials provided with the
 * distribution.
 *     * Neither the name of developer-krushna nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.


 *     Please contact Krushna by email mt.modder.hub@gmail.com if you need
 *     additional information or have any questions
 */


package modder.hub.dexeditor.activity;


import android.annotation.SuppressLint;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.text.TextUtils;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.widget.Toolbar;
import androidx.coordinatorlayout.widget.CoordinatorLayout;

import com.google.android.material.appbar.AppBarLayout;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.tabs.TabLayout;
import com.google.android.material.textfield.TextInputLayout;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.common.base.BaseActivity;
import io.github.abdurazaaqmohammed.ui.UiFields;
import io.github.abdurazaaqmohammed.ui.editor.EditorSettingsActivity;
import io.github.codehasan.colorpicker.extensions.Extensions;
import io.noties.markwon.Markwon;
import modder.hub.dexeditor.fragment.SettingsFragment;
import modder.hub.dexeditor.views.AlertCircularProgress;
import okhttp3.Call;
import okhttp3.Callback;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;

/*
Author @developer-krushna
Code fixed comments by ChatGPT
*/

public class AIOverViewActivity extends BaseActivity {
    private static final OkHttpClient AI_HTTP_CLIENT = new OkHttpClient.Builder()
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(45, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .build();
    private Call activeCall;
    private Toolbar toolbar;
    private TabLayout aiModeTabs;
    private TextView markdownText;
    private ScrollView scrollView;
    private EditText aiQuestionInput;
    private MaterialButton aiAskBtn;
    private Markwon markwon;
    private String smaliCode = "";
    private String GEMINI_API_KEY = "";
    private String GEMINI_MODEL = "gemini-2.5-flash";
    private AlertCircularProgress progressDialog;
    private final String DefaultMsg = "Explain what this Android Smali/Java code does, which flags/controllers it manages, compatibility risks, and register usage:\n\nCode:\n";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.ai_overview_activity);
        initialize(savedInstanceState);
        initializeLogic();

    }

    private void initialize(Bundle savedInstanceState) {
        toolbar = findViewById(R.id._toolbar);
        setSupportActionBar(toolbar);

        Objects.requireNonNull(getSupportActionBar()).setDisplayHomeAsUpEnabled(true);
        getSupportActionBar().setHomeButtonEnabled(true);

        toolbar.setNavigationOnClickListener(view -> onBackPressed());

        aiModeTabs = findViewById(R.id.aiModeTabs);
        markdownText = findViewById(R.id.markdownText);
        scrollView = findViewById(R.id.scrollView);
        aiQuestionInput = findViewById(R.id.aiQuestionInput);
        aiAskBtn = findViewById(R.id.aiAskBtn);
        markwon = Markwon.create(this);

        if (aiAskBtn != null) {
            aiAskBtn.setOnClickListener(v -> handleFollowUpQuestion());
        }

        if (aiModeTabs != null) {
            aiModeTabs.addTab(aiModeTabs.newTab().setText("Offline AI (Built-in)"));
            aiModeTabs.addTab(aiModeTabs.newTab().setText("Online AI (API)"));
            aiModeTabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
                @Override
                public void onTabSelected(TabLayout.Tab tab) {
                    if (tab.getPosition() == 0) {
                        runOfflineAnalysis();
                    } else {
                        GEMINI_API_KEY = SettingsFragment.getChatGptApiKey(AIOverViewActivity.this);
                        GEMINI_MODEL = SettingsFragment.getGeminiModel(AIOverViewActivity.this);
                        if (TextUtils.isEmpty(GEMINI_API_KEY)) {
                            renderMarkdown("## Online AI Not Configured\n\nNo Gemini API key found in Editor Settings.\n\n- Switch back to **Offline AI (Built-in)** tab for instant analysis with 0 internet.\n- Or set a Gemini API key in **Settings -> Editor Settings**.");
                        } else if (getSharedPreferences("editor_prefs", MODE_PRIVATE).getBoolean("ai_disclaimer_accepted", false)) {
                            runAiRequest();
                        } else {
                            showAiDisclaimerDialog();
                        }
                    }
                }
                @Override public void onTabUnselected(TabLayout.Tab tab) {}
                @Override public void onTabReselected(TabLayout.Tab tab) { onTabSelected(tab); }
            });
        }
    }

    private void initializeLogic() {
        setTitle(R.string.ai_explanation);
        markdownText.setTextIsSelectable(true);
        smaliCode = getIntent().getStringExtra("smali");
        if (smaliCode == null) smaliCode = "";
        GEMINI_API_KEY = SettingsFragment.getChatGptApiKey(this);
        GEMINI_MODEL = SettingsFragment.getGeminiModel(this);
        markdownText.setTextColor(MaterialColors.getColor(markdownText, android.R.attr.textColorPrimary));
        if (TextUtils.isEmpty(GEMINI_API_KEY)) {
            if (aiModeTabs != null && aiModeTabs.getTabCount() > 0) {
                aiModeTabs.selectTab(aiModeTabs.getTabAt(0));
            } else {
                runOfflineAnalysis();
            }
            return;
        }
        if (aiModeTabs != null && aiModeTabs.getTabCount() > 1) {
            aiModeTabs.selectTab(aiModeTabs.getTabAt(1));
            return;
        }
        if (getSharedPreferences("editor_prefs", MODE_PRIVATE).getBoolean("ai_disclaimer_accepted", false)) {
            runAiRequest();
        } else {
            showAiDisclaimerDialog();
        }
    }

    private void handleFollowUpQuestion() {
        String q = aiQuestionInput != null && aiQuestionInput.getText() != null
                ? aiQuestionInput.getText().toString().trim() : "";
        if (q.isEmpty()) {
            Extensions.showMessage(this, "Enter a question first");
            return;
        }
        int tabPos = aiModeTabs != null ? aiModeTabs.getSelectedTabPosition() : 0;
        if (tabPos == 0) {
            String ans = io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine
                    .answerOfflineQuestion(q, smaliCode);
            renderMarkdown(ans);
        } else {
            GEMINI_API_KEY = SettingsFragment.getChatGptApiKey(this);
            GEMINI_MODEL = SettingsFragment.getGeminiModel(this);
            if (TextUtils.isEmpty(GEMINI_API_KEY)) {
                renderMarkdown("## Online AI Not Configured\n\nSet an API key in Editor Settings, or switch to **Offline AI (Built-in)**.");
                return;
            }
            String fullPrompt = "Question: " + q + "\n\nContext:\n"
                    + io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.sliceFocusedContext(smaliCode);
            startAnalysis(fullPrompt);
        }
    }

    private void runOfflineAnalysis() {
        io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.AnalysisReport report =
                io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.analyzeClass("", smaliCode, "");
        String safetyGuide = modder.hub.dexeditor.smali.DexPatchSuggester.buildWhereToPatchGuide(smaliCode);
        String regInfo = io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.analyzeAvailableRegisters(smaliCode, 0);
        String flagsInfo = io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.extractFlagsAndControlPoints(smaliCode);

        StringBuilder md = new StringBuilder();
        md.append("## AP Manager Offline AI Explainer\n\n");
        md.append("**Tags:** `").append(report.protectionTags).append("`\n\n");
        md.append("### Code & Mechanism Summary\n```\n").append(report.summary).append("\n```\n\n");
        if (!flagsInfo.isEmpty()) {
            md.append("### Flags, Preferences & Control Branches\n```\n").append(flagsInfo).append("\n```\n\n");
        }
        md.append("### Where to Patch & Safety Guide\n```\n").append(safetyGuide).append("\n```\n\n");
        md.append("### Step-by-Step Reverse Engineering Guide\n").append(report.stepByStepGuide).append("\n\n");
        md.append("### Registers & Locals\n```\n").append(regInfo).append("\n```\n\n");
        md.append("### Frida Hook Template\n```javascript\n").append(report.fridaSnippet).append("```\n\n");
        md.append("> *Running 100% Offline (0 MB extra RAM). Tip: Configure a local `127.0.0.1` GGUF server or Gemini key in Editor Settings for natural-language Q&A.*\n");
        renderMarkdown(md.toString());
    }

    private void runAiRequest() {
        boolean allowEditPrompt = SettingsFragment.shouldEditAiPrompt(this);
        if (allowEditPrompt) {
            showPromptEditorDialog();
        } else {
            startAnalysis(DefaultMsg + smaliCode);
        }
    }

    private void showAiDisclaimerDialog() {
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.ai_usage_disclaimer)
                .setMessage(R.string.ai_warning)
                .setCancelable(false)
                .setNegativeButton(android.R.string.cancel, (dialog, which) -> finish())
                .setPositiveButton(R.string.agree, (dialog, which) -> {
                    getSharedPreferences("editor_prefs", MODE_PRIVATE).edit().putBoolean("ai_disclaimer_accepted", true).apply();
                    runAiRequest();
                })
                .show();
    }

    private void showPromptEditorDialog() {
        final EditText input = new EditText(this);
        input.setHint("Enter your custom prompt");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);

        FrameLayout container = new FrameLayout(this);
        int padding = (int) (20 * getResources().getDisplayMetrics().density);
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        params.leftMargin = padding;
        params.topMargin = padding;
        params.rightMargin = padding;
        params.bottomMargin = padding;
        TextInputLayout boxed =
                UiFields.wrap(this, input, null, 0);
        boxed.setLayoutParams(params);
        container.addView(boxed);

        AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                .setTitle("Edit Prompt")
                .setView(container)
                .setPositiveButton(android.R.string.ok, (dialogInterface, i) -> {
                    String customPrompt = input.getText().toString().trim();
                    if (customPrompt.isEmpty()) {
                        customPrompt = DefaultMsg + smaliCode;
                    } else {
                        customPrompt = customPrompt + "\n" + smaliCode;
                    }
                    startAnalysis(customPrompt);
                })
                .setNegativeButton(android.R.string.cancel, (dialogInterface, i) -> finish())
                .create();

        dialog.show();
    }

    @SuppressLint("SetTextI18n")
    private void startAnalysis(String prompt) {
        String activeModel = TextUtils.isEmpty(GEMINI_MODEL) || "gemini-3.5-flash-lite".equals(GEMINI_MODEL)
                ? "gemini-2.5-flash" : GEMINI_MODEL;
        executeAiRequest(prompt, activeModel, true);
    }

    private void executeAiRequest(String prompt, String modelName, boolean allowFallback) {
        if (Build.VERSION.SDK_INT < 20 || isFinishing() || isDestroyed()) return;
        if (activeCall != null) {
            try { activeCall.cancel(); } catch (Exception ignored) {}
        }
        progressDialogShow(true);

        try {
            String key = GEMINI_API_KEY == null ? "" : GEMINI_API_KEY.trim();
            boolean isOpenAiKey = key.startsWith("sk-") || key.startsWith("gsk_") || key.startsWith("sk-or-");
            Request request;
            if (isOpenAiKey) {
                String endpoint = key.startsWith("gsk_")
                        ? "https://api.groq.com/openai/v1/chat/completions"
                        : (key.startsWith("sk-or-")
                        ? "https://openrouter.ai/api/v1/chat/completions"
                        : "https://api.openai.com/v1/chat/completions");
                String oaModel = key.startsWith("gsk_") ? "llama-3.3-70b-versatile" : "gpt-4o-mini";
                JSONObject body = new JSONObject();
                body.put("model", oaModel);
                JSONArray msgs = new JSONArray();
                msgs.put(new JSONObject().put("role", "system").put("content",
                        "You are an Android reverse-engineering & debugging assistant helping analyze app flow, flags, crashes, and compatibility cleanly."));
                msgs.put(new JSONObject().put("role", "user").put("content", prompt));
                body.put("messages", msgs);
                request = new Request.Builder()
                        .url(endpoint)
                        .post(RequestBody.create(MediaType.parse("application/json"), body.toString()))
                        .addHeader("Authorization", "Bearer " + key)
                        .addHeader("Content-Type", "application/json")
                        .build();
            } else {
                JSONObject requestBody = new JSONObject();
                JSONArray contents = new JSONArray();
                JSONObject content = new JSONObject();
                JSONArray parts = new JSONArray();
                JSONObject part = new JSONObject();
                part.put("text", prompt);
                parts.put(part);
                content.put("parts", parts);
                contents.put(content);
                requestBody.put("contents", contents);

                request = new Request.Builder()
                        .url("https://generativelanguage.googleapis.com/v1beta/models/" + modelName + ":generateContent?key=" + key)
                        .post(RequestBody.create(MediaType.parse("application/json"), requestBody.toString()))
                        .addHeader("Content-Type", "application/json")
                        .build();
            }

            activeCall = AI_HTTP_CLIENT.newCall(request);
            activeCall.enqueue(new Callback() {
                @Override
                public void onFailure(@NonNull Call call, @NonNull IOException e) {
                    if (call.isCanceled()) return;
                    AppExecutors.runOnUiIfAlive(AIOverViewActivity.this, () -> {
                        progressDialogShow(false);
                        runOfflineAnalysis();
                        Extensions.showMessage(AIOverViewActivity.this, "Network error — switched to Offline AI");
                    });
                }

                @Override
                public void onResponse(@NonNull Call call, @NonNull Response response) throws IOException {
                    final int code;
                    final String responseBody;
                    try (Response res = response) {
                        code = res.code();
                        responseBody = res.body() != null ? res.body().string() : "";
                    }
                    if (!isOpenAiKey && (code == 404 || code == 400) && allowFallback && !"gemini-2.0-flash".equals(modelName)) {
                        AppExecutors.runOnUiIfAlive(AIOverViewActivity.this, () ->
                                executeAiRequest(prompt, "gemini-2.0-flash", false));
                        return;
                    }
                    AppExecutors.runOnUiIfAlive(AIOverViewActivity.this, () -> {
                        try {
                            JSONObject jsonResponse = new JSONObject(responseBody);
                            if (jsonResponse.has("candidates")) {
                                String generatedText = jsonResponse.getJSONArray("candidates")
                                        .getJSONObject(0)
                                        .getJSONObject("content")
                                        .getJSONArray("parts")
                                        .getJSONObject(0)
                                        .getString("text");
                                renderMarkdown(generatedText);
                            } else if (jsonResponse.has("choices")) {
                                String generatedText = jsonResponse.getJSONArray("choices")
                                        .getJSONObject(0)
                                        .getJSONObject("message")
                                        .getString("content");
                                renderMarkdown(generatedText);
                            } else {
                                renderMarkdown("### Online AI Error (HTTP " + code + ")\n```\n" + responseBody + "\n```\n\n> Switch to **Offline AI (Built-in)** tab above for immediate local analysis.");
                            }
                        } catch (Exception e) {
                            markdownText.setText("Error parsing response: " + e.getMessage());
                        }
                        progressDialogShow(false);
                    });
                }
            });
        } catch (JSONException e) {
            progressDialogShow(false);
            markdownText.setText("Error creating request");
        }
    }

    private void renderMarkdown(String content) {
        if (markwon == null) markwon = Markwon.create(this);
        markwon.setMarkdown(markdownText, content != null ? content : "");
    }

    @Override
    public void onBackPressed() {
        super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        if (activeCall != null) {
            try { activeCall.cancel(); } catch (Exception ignored) {}
            activeCall = null;
        }
        if (progressDialog != null) {
            try { progressDialog.dismiss(); } catch (Exception ignored) {}
            progressDialog = null;
        }
        super.onDestroy();
    }

    private void progressDialogShow(boolean show) {
        if (show) {
            if (isFinishing() || isDestroyed()) return;
            if (progressDialog == null) {
                progressDialog = new AlertCircularProgress(this);
            }
            progressDialog.setMessage("Generating...");
            progressDialog.show();
        } else if (progressDialog != null) {
            try { progressDialog.dismiss(); } catch (Exception ignored) {}
        }
    }
}