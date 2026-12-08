package io.github.abdurazaaqmohammed.feature.files;

import android.graphics.Typeface;
import android.text.Editable;
import android.text.Spannable;
import android.text.SpannableStringBuilder;
import android.text.TextWatcher;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.checkbox.MaterialCheckBox;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.abdurazaaqmohammed.MPManager.R;
import io.github.abdurazaaqmohammed.ui.common.util.UiButtons;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.CopyUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Interactive developer regex workbench for testing patterns, capture groups,
 * and replacement templates against sample code, logs, or Smali/XML snippets.
 */
public final class RegexTesterDialog {

    private static final String[][] PRESETS = {
            {"URL", "https?://[\\w.-]+(?:/[\\w./?%&=-]*)?"},
            {"IPv4", "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b"},
            {"Hex Color", "#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\\b"},
            {"UUID", "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b"},
            {"Smali Method", "\\.method\\s+[^\\n]*\\s+(\\w+)\\(([^)]*)\\)([\\w/;\\[]+)"}
    };

    private RegexTesterDialog() {
    }

    public static void show(MainActivity activity) {
        if (activity == null) return;
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(16 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, 0);

        HorizontalScrollView presetsScroll = new HorizontalScrollView(activity);
        LinearLayout presetsRow = new LinearLayout(activity);
        presetsRow.setOrientation(LinearLayout.HORIZONTAL);
        presetsScroll.addView(presetsRow);
        root.addView(presetsScroll);

        EditText etPattern = new EditText(activity);
        etPattern.setHint(R.string.regex_pattern_hint);
        etPattern.setTypeface(Typeface.MONOSPACE);
        etPattern.setText("https?://[\\w.-]+");
        root.addView(etPattern);

        LinearLayout flagsRow = new LinearLayout(activity);
        flagsRow.setOrientation(LinearLayout.HORIZONTAL);
        CheckBox cbCase = new MaterialCheckBox(activity);
        cbCase.setText(R.string.ignore_case);
        cbCase.setChecked(true);
        CheckBox cbMulti = new MaterialCheckBox(activity);
        cbMulti.setText("Multiline");
        cbMulti.setChecked(true);
        CheckBox cbDotAll = new MaterialCheckBox(activity);
        cbDotAll.setText("DotAll");
        flagsRow.addView(cbCase);
        flagsRow.addView(cbMulti);
        flagsRow.addView(cbDotAll);
        root.addView(flagsRow);

        EditText etSample = new EditText(activity);
        etSample.setHint(R.string.regex_sample_hint);
        etSample.setTypeface(Typeface.MONOSPACE);
        etSample.setMinLines(3);
        etSample.setMaxLines(5);
        etSample.setText("Endpoint: https://api.example.com/v1\nBackup: http://127.0.0.1:8080");
        root.addView(etSample);

        EditText etReplace = new EditText(activity);
        etReplace.setHint(R.string.regex_replace_hint);
        etReplace.setTypeface(Typeface.MONOSPACE);
        etReplace.setSingleLine(true);
        root.addView(etReplace);

        TextView tvStatus = new TextView(activity);
        tvStatus.setTextSize(12f);
        tvStatus.setTypeface(Typeface.DEFAULT_BOLD);
        tvStatus.setPadding(0, Math.round(6 * d), 0, Math.round(4 * d));
        root.addView(tvStatus);

        TextView tvResult = new TextView(activity);
        tvResult.setTypeface(Typeface.MONOSPACE);
        tvResult.setTextSize(12f);
        tvResult.setTextIsSelectable(true);
        tvResult.setPadding(Math.round(8 * d), Math.round(8 * d), Math.round(8 * d), Math.round(8 * d));
        tvResult.setBackgroundColor(0x16888888);
        root.addView(tvResult, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        Runnable evaluate = () -> {
            String pat = etPattern.getText().toString();
            String sample = etSample.getText().toString();
            String rep = etReplace.getText().toString();
            if (pat.isEmpty()) {
                tvStatus.setText(R.string.regex_enter_pattern);
                tvStatus.setTextColor(0xFF94A3B8);
                tvResult.setText(sample);
                return;
            }
            int flags = 0;
            if (cbCase.isChecked()) flags |= Pattern.CASE_INSENSITIVE;
            if (cbMulti.isChecked()) flags |= Pattern.MULTILINE;
            if (cbDotAll.isChecked()) flags |= Pattern.DOTALL;
            try {
                Pattern p = Pattern.compile(pat, flags);
                Matcher m = p.matcher(sample);
                SpannableStringBuilder highlighted = new SpannableStringBuilder(sample);
                StringBuilder groups = new StringBuilder();
                int count = 0;
                while (m.find()) {
                    count++;
                    int s = m.start();
                    int e = m.end();
                    if (e > s) {
                        highlighted.setSpan(new BackgroundColorSpan(0x5522C55E), s, e, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                        highlighted.setSpan(new ForegroundColorSpan(0xFF22C55E), s, e, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    }
                    if (count <= 20 && m.groupCount() > 0) {
                        groups.append("#").append(count).append(" [").append(s).append("..").append(e).append("]: ");
                        for (int g = 1; g <= m.groupCount(); g++) {
                            if (g > 1) groups.append(" | ");
                            groups.append("$").append(g).append("=\"").append(m.group(g)).append("\"");
                        }
                        groups.append('\n');
                    }
                    if (s == e) {
                        if (e < sample.length()) m.region(e + 1, sample.length());
                        else break;
                    }
                    if (count >= 500) break;
                }
                tvStatus.setText(String.format(Locale.ROOT, "Matches: %d%s", count, count >= 500 ? "+" : ""));
                tvStatus.setTextColor(count > 0 ? 0xFF22C55E : 0xFFF59E0B);
                if (!rep.isEmpty()) {
                    highlighted.append("\n\n--- Replace Preview ---\n");
                    highlighted.append(p.matcher(sample).replaceAll(rep));
                }
                if (groups.length() > 0) {
                    highlighted.append("\n\n--- Capture Groups ---\n").append(groups);
                }
                tvResult.setText(highlighted);
            } catch (Exception ex) {
                tvStatus.setText("Syntax error: " + ex.getMessage());
                tvStatus.setTextColor(0xFFEF4444);
                tvResult.setText(sample);
            }
        };

        for (String[] preset : PRESETS) {
            MaterialButton btn = UiButtons.create(activity, preset[0], UiButtons.Variant.OUTLINED);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.setMarginEnd(Math.round(6 * d));
            btn.setOnClickListener(v -> {
                etPattern.setText(preset[1]);
                evaluate.run();
            });
            presetsRow.addView(btn, lp);
        }

        TextWatcher watcher = new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { evaluate.run(); }
        };
        etPattern.addTextChangedListener(watcher);
        etSample.addTextChangedListener(watcher);
        etReplace.addTextChangedListener(watcher);
        cbCase.setOnCheckedChangeListener((b, c) -> evaluate.run());
        cbMulti.setOnCheckedChangeListener((b, c) -> evaluate.run());
        cbDotAll.setOnCheckedChangeListener((b, c) -> evaluate.run());
        evaluate.run();

        ScrollView sv = new ScrollView(activity);
        sv.addView(root);
        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.regex_tester_title)
                .setView(sv)
                .setNeutralButton(android.R.string.copy, (dlg, w) -> {
                    CopyUtil.copyToClipboard(activity, etPattern.getText().toString());
                    Extensions.showMessage(activity, R.string.copied_to_clipboard);
                })
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }
}
