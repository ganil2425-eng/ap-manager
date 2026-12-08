package io.github.abdurazaaqmohammed.feature.system;

import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;
import androidx.preference.PreferenceManager;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.io.File;
import java.util.List;

import io.github.abdurazaaqmohammed.MPManager.R;
import io.github.abdurazaaqmohammed.feature.apk.Aapt2BinaryManager;
import io.github.abdurazaaqmohammed.feature.apk.frida.FridaGadgetPatcher;
import io.github.abdurazaaqmohammed.plugins.packs.PackCatalog;
import io.github.abdurazaaqmohammed.plugins.packs.PackDescriptor;
import io.github.abdurazaaqmohammed.privilege.internal.NativeToolManager;
import io.github.abdurazaaqmohammed.ui.common.util.UiButtons;
import io.github.abdurazaaqmohammed.ui.common.util.UiFields;
import io.github.abdurazaaqmohammed.ui.viewer.CodecPackManager;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Manual, privacy-respecting Tool & Engine Update Hub.
 *
 * <p>Never phones home or checks anything in the background: users inspect
 * local SHA-256 verified tool status offline and explicitly trigger any
 * tool download, custom mirror URL override, or signed catalog refresh.</p>
 */
public final class ToolUpdatesManager {

    private ToolUpdatesManager() {}

    public static void show(AppCompatActivity activity) {
        if (activity == null) return;
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad / 2, pad, pad / 2);

        TextView statusView = new TextView(activity);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setTextSize(12f);
        statusView.setTextIsSelectable(true);
        statusView.setText(buildStatusReport(activity));
        root.addView(statusView);

        MaterialButton btnAapt2 = UiButtons.create(activity, R.string.apply, UiButtons.Variant.TONAL);
        btnAapt2.setText("Install / Re-Verify AAPT2 (~5 MB, SHA-256)");
        btnAapt2.setOnClickListener(v -> downloadAapt2(activity, statusView));
        root.addView(btnAapt2);

        MaterialButton btnAapt2Url = UiButtons.create(activity, R.string.edit, UiButtons.Variant.OUTLINED);
        btnAapt2Url.setText("Set Custom AAPT2 Mirror URL");
        btnAapt2Url.setOnClickListener(v -> editAapt2Mirror(activity, statusView));
        root.addView(btnAapt2Url);

        MaterialButton btnPacks = UiButtons.create(activity, android.R.string.ok, UiButtons.Variant.TONAL);
        btnPacks.setText("Refresh Signed Tool Packs Catalog");
        btnPacks.setOnClickListener(v -> refreshPackCatalog(activity, statusView));
        root.addView(btnPacks);

        MaterialButton btnCodecs = UiButtons.create(activity, R.string.apply, UiButtons.Variant.TONAL);
        btnCodecs.setText("Download / Verify LibVLC Codec Pack");
        btnCodecs.setOnClickListener(v -> downloadCodecs(activity, statusView));
        root.addView(btnCodecs);

        MaterialButton btnFridaClear = UiButtons.create(activity, android.R.string.ok, UiButtons.Variant.OUTLINED);
        btnFridaClear.setText("Reset Cached Frida Engine (" + FridaGadgetPatcher.FRIDA_VERSION + ")");
        btnFridaClear.setOnClickListener(v -> {
            File bundleDir = FridaGadgetPatcher.bundleDir(activity);
            File fridaParent = bundleDir.getParentFile();
            deleteRecursive(bundleDir);
            if (fridaParent != null) {
                File[] children = fridaParent.listFiles();
                if (children != null) {
                    for (File c : children) {
                        if (c.isDirectory() && c.getName().startsWith("gadget-")) deleteRecursive(c);
                    }
                }
            }
            Extensions.showMessage(activity, "Frida cache cleared; next inject will fetch latest configured release.");
            statusView.setText(buildStatusReport(activity));
        });
        root.addView(btnFridaClear);

        ScrollView sv = new ScrollView(activity);
        sv.addView(root);

        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.tool_updates_title)
                .setView(sv)
                .setNegativeButton(R.string.close, null)
                .show();
    }

    private static String buildStatusReport(Context context) {
        StringBuilder sb = new StringBuilder();
        sb.append("Device ABI: ").append(NativeToolManager.deviceAbi())
                .append("  |  Android SDK: ").append(android.os.Build.VERSION.SDK_INT).append('\n');
        sb.append("Telemetry: OFF  |  Login: None (100% Local)\n\n");

        boolean aaptReady = Aapt2BinaryManager.isReady(context);
        sb.append("• AAPT2 Binary: ").append(aaptReady ? "READY (SHA-256 verified)" : "Not installed / Download on demand").append('\n');

        boolean fridaReady = FridaGadgetPatcher.isBundleReady(context);
        sb.append("• Frida Engine (v").append(FridaGadgetPatcher.FRIDA_VERSION).append("): ")
                .append(fridaReady ? "Bundle cached locally" : "Download on demand").append('\n');

        List<PackDescriptor> packs = PackCatalog.load(context);
        sb.append("• Extension Tool Packs: ").append(packs.size()).append(" pack(s) in local catalog\n");

        boolean codecs = CodecPackManager.isInstalled(context);
        sb.append("• LibVLC Codecs: ").append(codecs ? "Installed & verified" : "Optional (install on demand)").append("\n\n");

        sb.append("Bundled Offline Engines (Always Ready):\n")
                .append("  - Smali / Baksmali & FastDexPatch\n")
                .append("  - JADX Smali-to-Java Decompiler\n")
                .append("  - REAndroid APK / ARSC / AXML Engine\n")
                .append("  - Signature Killer v2 (HiddenApiBypass + PMS)\n")
                .append("  - Cross-Version Compat Patcher & 16KB Align\n")
                .append("  - x64dbg Live Process Debugger & Hex Inspector\n");
        return sb.toString();
    }

    private static void downloadAapt2(AppCompatActivity activity, TextView statusView) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Downloading & verifying AAPT2 (SHA-256)...");
        AppExecutors.io().execute(() -> {
            try {
                Aapt2BinaryManager.download(activity, (done, total) -> {
                    if (total > 0) {
                        pm.setText("AAPT2: " + (done / 1024) + " KB / " + (total / 1024) + " KB");
                    }
                });
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    statusView.setText(buildStatusReport(activity));
                    Extensions.showMessage(activity, "AAPT2 ready & SHA-256 verified");
                });
            } catch (Exception e) {
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () ->
                        Extensions.showMessage(activity, "AAPT2 update failed: " + e.getMessage()));
            }
        });
    }

    private static void editAapt2Mirror(AppCompatActivity activity, TextView statusView) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(activity);
        TextInputLayout box = UiFields.box(activity, "AAPT2 .tar.xz URL (leave blank for default)");
        TextInputEditText et = new TextInputEditText(box.getContext());
        et.setText(prefs.getString("aapt2_url", ""));
        box.addView(et);
        new MaterialAlertDialogBuilder(activity)
                .setTitle("Custom AAPT2 Mirror URL")
                .setView(box)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.save, (d, w) -> {
                    String val = et.getText() == null ? "" : et.getText().toString().trim();
                    prefs.edit().putString("aapt2_url", val).apply();
                    statusView.setText(buildStatusReport(activity));
                    Extensions.showMessage(activity, val.isEmpty() ? "Reset to default AAPT2 URL" : "Saved custom mirror");
                })
                .show();
    }

    private static void refreshPackCatalog(AppCompatActivity activity, TextView statusView) {
        Extensions.showMessage(activity, "Checking signed pack catalog...");
        PackCatalog.refreshAsync(activity, fresh -> AppExecutors.runOnUiIfAlive(activity, () -> {
            statusView.setText(buildStatusReport(activity));
            Extensions.showMessage(activity, fresh != null
                    ? "Pack catalog refreshed (" + fresh.size() + " packs)"
                    : "Catalog unchanged (offline or signature unchanged)");
        }));
    }

    private static void downloadCodecs(AppCompatActivity activity, TextView statusView) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText("Downloading & verifying LibVLC codecs...");
        AppExecutors.io().execute(() -> {
            try {
                CodecPackManager.ensureLoaded(activity, true, (done, total) -> {
                    if (total > 0) {
                        pm.setText("Codecs: " + (done / (1024 * 1024)) + " MB / " + (total / (1024 * 1024)) + " MB");
                    }
                });
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    statusView.setText(buildStatusReport(activity));
                    Extensions.showMessage(activity, "Codec pack verified & ready");
                });
            } catch (Exception e) {
                pm.dismiss();
                AppExecutors.runOnUiIfAlive(activity, () ->
                        Extensions.showMessage(activity, "Codec update failed: " + e.getMessage()));
            }
        });
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) deleteRecursive(c);
        }
        f.delete();
    }
}
