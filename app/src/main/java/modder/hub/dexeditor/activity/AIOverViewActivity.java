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
    private Toolbar toolbar;
    private TabLayout aiModeTabs;
    private TextView markdownText;
    private ScrollView scrollView;
    private Markwon markwon;
    private String smaliCode = "";
    private String GEMINI_API_KEY = "";
    private String GEMINI_MODEL = "gemini-3.5-flash-lite";
    private AlertCircularProgress progressDialog;
    private final String DefaultMsg = "Analyze this Smali method and explain the register usage:\n\nMethod:\n";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.ai_overview_activity);
        initialize(savedInstanceState);
        initializeLogic();

    }

    private void initialize(Bundle savedInstanceState) {
        appBarLayout = findViewById(R.id._app_bar);
        coordinatorLayout = findViewById(R.id._coordinator);
        toolbar = findViewById(R.id._toolbar);
        setSupportActionBar(toolbar);

        Objects.requireNonNull(getSupportActionBar()).setDisplayHomeAsUpEnabled(true);
        getSupportActionBar().setHomeButtonEnabled(true);

        toolbar.setNavigationOnClickListener(view -> onBackPressed());

        aiModeTabs = findViewById(R.id.aiModeTabs);
        markdownText = findViewById(R.id.markdownText);
        scrollView = findViewById(R.id.scrollView);
        markwon = Markwon.create(this);

        if (aiModeTabs != null) {
            aiModeTabs.addTab(aiModeTabs.newTab().setText("Offline AI (Built-in)"));
            aiModeTabs.addTab(aiModeTabs.newTab().setText("Online AI (Gemini)"));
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

    private void runOfflineAnalysis() {
        io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.AnalysisReport report =
                io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.analyzeClass("", smaliCode, "");
        String safetyGuide = modder.hub.dexeditor.smali.DexPatchSuggester.buildWhereToPatchGuide(smaliCode);
        String regInfo = io.github.abdurazaaqmohammed.feature.dex.OfflineReAiEngine.analyzeAvailableRegisters(smaliCode, 0);

        StringBuilder md = new StringBuilder();
        md.append("## AP Manager Offline AI Explainer\n\n");
        md.append("**Tags:** `").append(report.protectionTags).append("`\n\n");
        md.append("### Code & Mechanism Summary\n```\n").append(report.summary).append("\n```\n\n");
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
        progressDialogShow(true);
        if(Build.VERSION.SDK_INT < 20) return;
        OkHttpClient client = new OkHttpClient.Builder()
                .connectTimeout(30, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .writeTimeout(30, TimeUnit.SECONDS)
                .build();

        try {
            // Build the request JSON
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

            Request request = new Request.Builder()
                    .url("https://generativelanguage.googleapis.com/v1beta/models/" + GEMINI_MODEL + ":generateContent?key=" + GEMINI_API_KEY)
                    .post(RequestBody.create(MediaType.parse("application/json"), requestBody.toString()))
                    .addHeader("Content-Type", "application/json")
                    .build();

            client.newCall(request).enqueue(new Callback() {
                @Override
                public void onFailure(@NonNull Call call, IOException e) {
                    AppExecutors.runOnUiIfAlive(AIOverViewActivity.this, new Runnable() {
                        @SuppressLint("SetTextI18n")
                        @Override
                        public void run() {
                            progressDialogShow(false);
                            runOfflineAnalysis();
                        }
                    });
                }

                @Override
                public void onResponse(@NonNull Call call, @NonNull Response response) throws IOException {
                    final String responseBody;
                    try (Response res = response) {
                        responseBody = res.body() != null ? res.body().string() : "";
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
                            } else {
                                renderMarkdown("### Online AI Error\n```\n" + responseBody + "\n```");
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

    private void progressDialogShow(boolean show) {
        if (show) {
            if (progressDialog == null) {
                progressDialog = new AlertCircularProgress(this);
            }
            progressDialog.setMessage("Generating...");
            progressDialog.show();
        } else if (progressDialog != null) {
            progressDialog.dismiss();
        }
    }
}