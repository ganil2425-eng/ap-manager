package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;
import android.widget.CheckBox;
import android.widget.LinearLayout;

import com.apk.axml.aXMLEncoder;
import com.apk.axml.aXMLUtils.StringPoolChunk;
import com.reandroid.arsc.chunk.PackageBlock;
import com.reandroid.arsc.chunk.TableBlock;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;
import com.reandroid.arsc.value.Entry;
import com.reandroid.arsc.value.ValueType;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;

import io.github.abdurazaaqmohammed.MPManager.R;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * APK Debugging & MITM Helper:
 * <ul>
 *   <li>Sets {@code android:debuggable="true"} for JDWP / jdb / Android Studio attachment</li>
 *   <li>Sets {@code android:usesCleartextTraffic="true"}</li>
 *   <li>Injects a compiled binary {@code res/xml/mp_debug_nsc.xml} trusting both system and user CA certificates (MITM debugging)</li>
 * </ul>
 */
public final class ApkDebugMitmPatcher {

    private static final int ATTR_DEBUGGABLE = 0x0101000f;
    private static final int ATTR_CLEARTEXT = 0x010104ec;
    private static final int ATTR_NETWORK_SECURITY_CONFIG = 0x01010527;

    private static final String NSC_XML =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
            + "<network-security-config>\n"
            + "    <base-config cleartextTrafficPermitted=\"true\">\n"
            + "        <trust-anchors>\n"
            + "            <certificates src=\"system\" />\n"
            + "            <certificates src=\"user\" />\n"
            + "        </trust-anchors>\n"
            + "    </base-config>\n"
            + "</network-security-config>\n";

    private ApkDebugMitmPatcher() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad / 2, pad, pad / 2);

        CheckBox cbDebug = new CheckBox(activity);
        cbDebug.setText(R.string.debug_mitm_opt_debuggable);
        cbDebug.setChecked(true);
        layout.addView(cbDebug);

        CheckBox cbTrustUser = new CheckBox(activity);
        cbTrustUser.setText(R.string.debug_mitm_opt_user_ca);
        cbTrustUser.setChecked(true);
        layout.addView(cbTrustUser);

        CheckBox cbCleartext = new CheckBox(activity);
        cbCleartext.setText(R.string.debug_mitm_opt_cleartext);
        cbCleartext.setChecked(true);
        layout.addView(cbCleartext);

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle(R.string.debug_mitm_patch)
                .setView(layout)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.apply, (d, w) -> {
                    boolean debuggable = cbDebug.isChecked();
                    boolean trustUserCa = cbTrustUser.isChecked();
                    boolean cleartext = cbCleartext.isChecked();
                    if (!debuggable && !trustUserCa && !cleartext) return;

                    SignWrapper.requireAuth(activity, sw -> {
                        ProgressManager pm = new ProgressManager(activity, true).show();
                        pm.setText(activity.getString(R.string.debug_mitm_patch));
                        AppExecutors.io().execute(() -> {
                            File unsigned = null;
                            try {
                                unsigned = patch(activity, apk, debuggable, trustUserCa, cleartext);
                                File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(),
                                        apk.getName().replaceFirst("(?i)\\.apk$", "") + "_debug_signed.apk"));
                                sw.signApk(unsigned, signed);
                                unsigned.delete();
                                pm.dismiss();
                                AppExecutors.runOnUiIfAlive(activity, () -> {
                                    Extensions.showMessage(activity, activity.getString(
                                            R.string.debug_mitm_done, signed.getName()));
                                    activity.refreshAllPanes();
                                });
                            } catch (Exception e) {
                                if (unsigned != null && unsigned.exists()) unsigned.delete();
                                pm.dismiss();
                                new ErrorUtil(activity).showError(e);
                            }
                        });
                    });
                })
                .show());
    }

    public static File patch(Context context, File inputApk,
                             boolean enableDebuggable, boolean trustUserCa, boolean enableCleartext) throws Exception {
        if (context == null || inputApk == null || !inputApk.isFile()) {
            throw new IOException("Invalid APK file");
        }
        File workDir = new File(context.getCacheDir(), "debugmitm_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }

        try (ZipFile zip = new ZipFile(inputApk)) {
            FileHeader manHdr = zip.getFileHeader("AndroidManifest.xml");
            if (manHdr == null) throw new IOException("APK has no AndroidManifest.xml");

            AndroidManifestBlock manifest;
            try (InputStream is = zip.getInputStream(manHdr)) {
                manifest = AndroidManifestBlock.load(new ByteArrayInputStream(readAll(is)));
            }

            ResXmlElement app = manifest.getOrCreateApplicationElement();
            if (enableDebuggable) {
                app.getOrCreateAndroidAttribute("debuggable", ATTR_DEBUGGABLE).setValueAsBoolean(true);
            }
            if (enableCleartext) {
                app.getOrCreateAndroidAttribute("usesCleartextTraffic", ATTR_CLEARTEXT).setValueAsBoolean(true);
            }

            Map<String, File> replacements = new HashMap<>();
            Map<String, File> additions = new HashMap<>();

            if (trustUserCa) {
                byte[] nscBytes = new aXMLEncoder().encodeString(
                        NSC_XML, context, null, StringPoolChunk.Encoding.UTF8);
                File nscFile = new File(workDir, "mp_debug_nsc.xml");
                try (FileOutputStream fos = new FileOutputStream(nscFile)) {
                    fos.write(nscBytes);
                }

                FileHeader arscHdr = zip.getFileHeader("resources.arsc");
                if (arscHdr == null) throw new IOException("APK has no resources.arsc");
                TableBlock table;
                try (InputStream is = zip.getInputStream(arscHdr)) {
                    table = TableBlock.load(new ByteArrayInputStream(readAll(is)));
                }
                PackageBlock pkg = table.pickOne();
                if (pkg == null) throw new IOException("No resource package in resources.arsc");
                String nscEntryPath = "res/xml/mp_debug_nsc.xml";
                Entry xmlEntry = pkg.getOrCreate("", "xml", "mp_debug_nsc");
                xmlEntry.setValueAsString(nscEntryPath);
                table.refresh();

                File patchedArsc = new File(workDir, "resources.arsc");
                table.writeBytes(patchedArsc);
                replacements.put("resources.arsc", patchedArsc);

                if (zip.getFileHeader(nscEntryPath) != null) {
                    replacements.put(nscEntryPath, nscFile);
                } else {
                    additions.put(nscEntryPath, nscFile);
                }

                ResXmlAttribute nscAttr = app.getOrCreateAndroidAttribute(
                        "networkSecurityConfig", ATTR_NETWORK_SECURITY_CONFIG);
                nscAttr.setValueType(ValueType.REFERENCE);
                nscAttr.setData(xmlEntry.getResourceId());
            }

            manifest.refresh();
            File patchedManifest = new File(workDir, "AndroidManifest.xml");
            manifest.writeBytes(patchedManifest);
            replacements.put("AndroidManifest.xml", patchedManifest);

            String base = inputApk.getName().replaceFirst("(?i)\\.apk$", "");
            File outApk = FileUtils.getUnusedFile(new File(inputApk.getParentFile(), base + "_debug.apk"));
            ApkZipAlignUtil.rebuildApk(inputApk, outApk, replacements, null, additions, null);
            return outApk;
        } finally {
            deleteDir(workDir);
        }
    }

    private static byte[] readAll(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static void deleteDir(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] children = dir.listFiles();
        if (children != null) {
            for (File c : children) {
                if (c.isDirectory()) deleteDir(c);
                else c.delete();
            }
        }
        dir.delete();
    }
}
