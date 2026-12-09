package io.github.abdurazaaqmohammed.feature.system;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.apmanager.app.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.io.File;
import java.io.FileInputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.CRC32;

import io.github.abdurazaaqmohammed.ui.editor.FilePickerDialog;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Built-in Developer & Reverse-Engineering Workbench:
 * replaces standalone lightweight text/random pack downloads with offline Base64,
 * URL, Hex, Binary, Multi-Hash (MD5/SHA/CRC32), JWT Decoder, JSON Formatter,
 * Regex Tester, Color Converter, and UUID/Token Generator.
 */
public final class DevWorkbenchDialog {

    private static final String[] MODES = {
            "Base64 Encode",
            "Base64 Decode",
            "URL Encode",
            "URL Decode",
            "UTF-8 -> Hex",
            "Hex -> UTF-8",
            "UTF-8 -> Binary",
            "Binary -> UTF-8",
            "Hashes (MD5 / SHA / CRC32)",
            "JWT Token Decoder",
            "JSON Pretty / Minify",
            "Regex Tester (line1=regex, rest=text)",
            "Color Converter (#HEX <-> int)",
            "UUID & Secure Random Tokens",
            "Case & Byte/Char Counter"
    };

    private DevWorkbenchDialog() {}

    public static void show(AppCompatActivity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        Spinner modeSpinner = new Spinner(activity);
        ArrayAdapter<String> adapter = new ArrayAdapter<>(activity, android.R.layout.simple_spinner_dropdown_item, MODES);
        modeSpinner.setAdapter(adapter);
        root.addView(modeSpinner);

        EditText inputEt = new EditText(activity);
        inputEt.setHint("Paste text, JWT, JSON, #color, regex + input...");
        inputEt.setTypeface(Typeface.MONOSPACE);
        inputEt.setTextSize(12.5f);
        inputEt.setMinLines(3);
        inputEt.setMaxLines(6);
        inputEt.setGravity(Gravity.TOP | Gravity.START);
        root.addView(inputEt);

        HorizontalScrollView btnScroll = new HorizontalScrollView(activity);
        LinearLayout btnRow = new LinearLayout(activity);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        btnRow.setPadding(0, Math.round(4 * d), 0, Math.round(4 * d));
        btnScroll.addView(btnRow);
        root.addView(btnScroll);

        Button btnRun = new Button(activity, null, android.R.attr.buttonStyleSmall);
        btnRun.setText("Run / Refresh");
        btnRun.setAllCaps(false);
        btnRow.addView(btnRun);

        Button btnSwap = new Button(activity, null, android.R.attr.buttonStyleSmall);
        btnSwap.setText("Swap Out->In");
        btnSwap.setAllCaps(false);
        btnRow.addView(btnSwap);

        Button btnLoadFile = new Button(activity, null, android.R.attr.buttonStyleSmall);
        btnLoadFile.setText("Load File (<1MB)");
        btnLoadFile.setAllCaps(false);
        btnRow.addView(btnLoadFile);

        Button btnClear = new Button(activity, null, android.R.attr.buttonStyleSmall);
        btnClear.setText("Clear");
        btnClear.setAllCaps(false);
        btnRow.addView(btnClear);

        TextView outputTv = new TextView(activity);
        outputTv.setTypeface(Typeface.MONOSPACE);
        outputTv.setTextSize(12f);
        outputTv.setTextIsSelectable(true);
        outputTv.setPadding(Math.round(6 * d), Math.round(6 * d), Math.round(6 * d), Math.round(6 * d));

        ScrollView outScroll = new ScrollView(activity);
        outScroll.addView(outputTv);
        root.addView(outScroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(250 * d)));

        Runnable evaluate = () -> {
            int pos = modeSpinner.getSelectedItemPosition();
            String raw = inputEt.getText() != null ? inputEt.getText().toString() : "";
            outputTv.setText(compute(pos, raw));
        };

        modeSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (position == 11 && inputEt.getText().length() == 0) {
                    inputEt.setHint("Line 1: regex pattern (e.g. \\b[A-Z0-9._%+-]+\\b)\nLine 2+: text to match");
                } else if (position == 13) {
                    inputEt.setHint("Optional: token byte length (default 24)");
                } else {
                    inputEt.setHint("Paste text, JWT, JSON, #color, etc...");
                }
                evaluate.run();
            }
            @Override public void onNothingSelected(AdapterView<?> parent) {}
        });

        inputEt.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { evaluate.run(); }
        });

        btnRun.setOnClickListener(v -> evaluate.run());
        btnSwap.setOnClickListener(v -> {
            String out = outputTv.getText().toString();
            if (!out.isEmpty()) inputEt.setText(out);
        });
        btnClear.setOnClickListener(v -> {
            inputEt.setText("");
            outputTv.setText("");
        });
        btnLoadFile.setOnClickListener(v -> {
            FilePickerDialog.Properties props = new FilePickerDialog.Properties();
            props.selection_mode = FilePickerDialog.SINGLE_MODE;
            props.selection_type = FilePickerDialog.FILE_SELECT;
            props.restoreLastPath = true;
            FilePickerDialog picker = new FilePickerDialog(activity, props);
            picker.setTitle("Pick file to inspect (< 1 MB)");
            picker.setDialogSelectionListener(files -> {
                if (files == null || files.length == 0) return;
                File f = new File(files[0]);
                if (!f.isFile()) return;
                if (f.length() > 1024 * 1024) {
                    Extensions.showMessage(activity, "File > 1 MB; computing hashes only.");
                    AppExecutors.io().execute(() -> {
                        String hashSummary = hashFile(f);
                        AppExecutors.runOnUiIfAlive(activity, () -> outputTv.setText(hashSummary));
                    });
                    return;
                }
                AppExecutors.io().execute(() -> {
                    try (FileInputStream fis = new FileInputStream(f)) {
                        byte[] buf = new byte[(int) f.length()];
                        int off = 0;
                        int n;
                        while (off < buf.length && (n = fis.read(buf, off, buf.length - off)) != -1) {
                            off += n;
                        }
                        String text = new String(buf, 0, off, StandardCharsets.UTF_8);
                        AppExecutors.runOnUiIfAlive(activity, () -> inputEt.setText(text));
                    } catch (Exception e) {
                        AppExecutors.runOnUiIfAlive(activity, () ->
                                Extensions.showMessage(activity, "Read error: " + e.getMessage()));
                    }
                });
            });
            picker.show();
        });

        evaluate.run();

        new MaterialAlertDialogBuilder(activity)
                .setTitle("Dev & RE Workbench (Built-In)")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(android.R.string.copy, (dlg, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("Workbench Output", outputTv.getText().toString()));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                })
                .show();
    }

    private static String compute(int mode, String raw) {
        try {
            byte[] bytes = raw.getBytes(StandardCharsets.UTF_8);
            return switch (mode) {
                case 0 -> Base64.encodeToString(bytes, Base64.NO_WRAP);
                case 1 -> new String(Base64.decode(raw.trim(), Base64.DEFAULT), StandardCharsets.UTF_8);
                case 2 -> URLEncoder.encode(raw, "UTF-8");
                case 3 -> URLDecoder.decode(raw, "UTF-8");
                case 4 -> toHex(bytes);
                case 5 -> new String(fromHex(raw), StandardCharsets.UTF_8);
                case 6 -> toBinary(bytes);
                case 7 -> new String(fromBinary(raw), StandardCharsets.UTF_8);
                case 8 -> computeHashes(bytes);
                case 9 -> decodeJwt(raw.trim());
                case 10 -> formatJson(raw.trim());
                case 11 -> testRegex(raw);
                case 12 -> convertColor(raw.trim());
                case 13 -> generateRandom(raw.trim());
                case 14 -> countAndCase(raw);
                default -> "";
            };
        } catch (Exception e) {
            return "Error: " + e.getMessage();
        }
    }

    private static String computeHashes(byte[] data) throws Exception {
        CRC32 crc = new CRC32();
        crc.update(data);
        return "Bytes:   " + data.length
                + "\nCRC32:   " + String.format(Locale.ROOT, "%08x", crc.getValue())
                + "\nMD5:     " + digest("MD5", data)
                + "\nSHA-1:   " + digest("SHA-1", data)
                + "\nSHA-256: " + digest("SHA-256", data)
                + "\nSHA-512: " + digest("SHA-512", data);
    }

    private static String hashFile(File f) {
        try (FileInputStream fis = new FileInputStream(f)) {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            CRC32 crc = new CRC32();
            byte[] buf = new byte[65536];
            int n;
            while ((n = fis.read(buf)) != -1) {
                md5.update(buf, 0, n);
                sha1.update(buf, 0, n);
                sha256.update(buf, 0, n);
                crc.update(buf, 0, n);
            }
            return "File:    " + f.getName()
                    + "\nSize:    " + f.length() + " B"
                    + "\nCRC32:   " + String.format(Locale.ROOT, "%08x", crc.getValue())
                    + "\nMD5:     " + toHexCompact(md5.digest())
                    + "\nSHA-1:   " + toHexCompact(sha1.digest())
                    + "\nSHA-256: " + toHexCompact(sha256.digest());
        } catch (Exception e) {
            return "Hash error: " + e.getMessage();
        }
    }

    private static String digest(String alg, byte[] data) throws Exception {
        return toHexCompact(MessageDigest.getInstance(alg).digest(data));
    }

    private static String toHexCompact(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format(Locale.ROOT, "%02x", x & 0xFF));
        return sb.toString();
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 3);
        for (int i = 0; i < b.length; i++) {
            if (i > 0) sb.append(' ');
            sb.append(String.format(Locale.ROOT, "%02X", b[i] & 0xFF));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String hex) {
        String clean = hex.replaceAll("[^0-9A-Fa-f]", "");
        if ((clean.length() & 1) != 0) throw new IllegalArgumentException("Odd hex length");
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String toBinary(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 9);
        for (int i = 0; i < b.length; i++) {
            if (i > 0) sb.append(' ');
            for (int bit = 7; bit >= 0; bit--) {
                sb.append(((b[i] >> bit) & 1) == 1 ? '1' : '0');
            }
        }
        return sb.toString();
    }

    private static byte[] fromBinary(String bin) {
        String clean = bin.replaceAll("[^01]", "");
        if (clean.length() % 8 != 0) throw new IllegalArgumentException("Bit count must be multiple of 8");
        byte[] out = new byte[clean.length() / 8];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 8, (i + 1) * 8), 2);
        }
        return out;
    }

    private static String decodeJwt(String jwt) throws Exception {
        if (jwt.isEmpty()) return "Paste a 3-part JWT token (header.payload.sig) above.";
        String[] parts = jwt.split("\\.");
        if (parts.length < 2) return "Not a valid JWT (expected at least 2 '.'-separated parts).";
        String hdr = new String(Base64.decode(parts[0], Base64.URL_SAFE | Base64.NO_WRAP), StandardCharsets.UTF_8);
        String pay = new String(Base64.decode(parts[1], Base64.URL_SAFE | Base64.NO_WRAP), StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder();
        sb.append("=== HEADER ===\n").append(formatJson(hdr));
        sb.append("\n\n=== PAYLOAD ===\n").append(formatJson(pay));
        try {
            JSONObject obj = new JSONObject(pay);
            SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.ROOT);
            if (obj.has("iat")) sb.append("\n\niat: ").append(fmt.format(new Date(obj.getLong("iat") * 1000L)));
            if (obj.has("exp")) {
                long expMs = obj.getLong("exp") * 1000L;
                sb.append("\nexp: ").append(fmt.format(new Date(expMs)))
                        .append(expMs < System.currentTimeMillis() ? " [EXPIRED]" : " [VALID TIME]");
            }
        } catch (Exception ignored) {}
        sb.append("\n\nSignature bytes len: ").append(parts.length > 2 ? parts[2].length() : 0);
        return sb.toString();
    }

    private static String formatJson(String json) throws Exception {
        if (json.isEmpty()) return "Paste JSON to pretty-print (space-separated) + minified size.";
        Object val = new JSONTokener(json).nextValue();
        String pretty;
        String min;
        if (val instanceof JSONObject o) {
            pretty = o.toString(2);
            min = o.toString();
        } else if (val instanceof JSONArray a) {
            pretty = a.toString(2);
            min = a.toString();
        } else {
            return String.valueOf(val);
        }
        return pretty + "\n\n--- Minified (" + min.length() + " chars) ---\n" + min;
    }

    private static String testRegex(String raw) {
        int nl = raw.indexOf('\n');
        if (nl < 0) return "Line 1 = regex pattern\nLines 2+ = target text";
        String regex = raw.substring(0, nl);
        String body = raw.substring(nl + 1);
        Pattern p = Pattern.compile(regex, Pattern.MULTILINE);
        Matcher m = p.matcher(body);
        StringBuilder sb = new StringBuilder();
        int count = 0;
        while (m.find() && count < 100) {
            count++;
            sb.append('#').append(count).append(" [").append(m.start()).append("..").append(m.end()).append("]: ")
                    .append(m.group()).append('\n');
        }
        return "Matches: " + count + (count >= 100 ? " (capped)" : "") + "\n\n" + sb;
    }

    private static String convertColor(String raw) {
        if (raw.isEmpty()) return "Enter #RRGGBB, #AARRGGBB, or signed int (e.g. -16776961).";
        int color;
        if (raw.startsWith("#")) {
            color = Color.parseColor(raw);
        } else if (raw.startsWith("0x") || raw.startsWith("0X")) {
            color = (int) Long.parseLong(raw.substring(2), 16);
        } else {
            color = Integer.parseInt(raw);
        }
        int a = Color.alpha(color), r = Color.red(color), g = Color.green(color), b = Color.blue(color);
        return String.format(Locale.ROOT,
                "ARGB Hex: #%08X\nRGB Hex:  #%06X\nSigned:   %d\nSmali:    0x%08x\nRGBA:     rgb(%d, %d, %d) alpha=%d (%.0f%%)",
                color, (color & 0xFFFFFF), color, color, r, g, b, a, (a / 255f) * 100f);
    }

    private static String generateRandom(String raw) {
        int len = 24;
        try { if (!raw.isEmpty()) len = Math.max(8, Math.min(64, Integer.parseInt(raw))); } catch (Exception ignored) {}
        SecureRandom sr = new SecureRandom();
        byte[] buf = new byte[len];
        sr.nextBytes(buf);
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_";
        StringBuilder pw = new StringBuilder(len);
        for (int i = 0; i < len; i++) pw.append(chars.charAt(sr.nextInt(chars.length())));
        return "UUID v4:      " + UUID.randomUUID()
                + "\nHex (" + len + "B):  " + toHexCompact(buf)
                + "\nBase64URL:    " + Base64.encodeToString(buf, Base64.URL_SAFE | Base64.NO_WRAP)
                + "\nPassword(" + len + "): " + pw;
    }

    private static String countAndCase(String raw) {
        int lines = raw.isEmpty() ? 0 : raw.split("\r?\n", -1).length;
        int words = raw.trim().isEmpty() ? 0 : raw.trim().split("\\s+").length;
        int bytes = raw.getBytes(StandardCharsets.UTF_8).length;
        return "Chars: " + raw.length() + " | UTF-8 Bytes: " + bytes + " | Words: " + words + " | Lines: " + lines
                + "\n\n--- UPPERCASE ---\n" + raw.toUpperCase(Locale.ROOT)
                + "\n\n--- lowercase ---\n" + raw.toLowerCase(Locale.ROOT);
    }
}
