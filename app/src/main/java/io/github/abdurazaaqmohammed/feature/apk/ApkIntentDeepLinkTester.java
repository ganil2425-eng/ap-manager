package io.github.abdurazaaqmohammed.feature.apk;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.widget.EditText;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.reandroid.app.AndroidManifest;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.model.FileHeader;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.CopyUtil;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Inspects exported Activities and Deep-Link URI schemes in an APK's manifest and
 * lets app developers test-launch them when the app is installed on the device.
 */
public final class ApkIntentDeepLinkTester {

    private ApkIntentDeepLinkTester() {
    }

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        AppExecutors.io().execute(() -> {
            String pkgName = "";
            List<String> activities = new ArrayList<>();
            Set<String> deepLinks = new LinkedHashSet<>();

            try (ZipFile zf = new ZipFile(apk)) {
                FileHeader fh = zf.getFileHeader("AndroidManifest.xml");
                if (fh == null) throw new IllegalStateException("AndroidManifest.xml missing");
                byte[] raw;
                try (InputStream is = zf.getInputStream(fh);
                     ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
                    raw = baos.toByteArray();
                }
                AndroidManifestBlock man = AndroidManifestBlock.load(new ByteArrayInputStream(raw));
                pkgName = man.getPackageName() != null ? man.getPackageName() : "";
                ResXmlElement app = man.getApplicationElement();
                if (app != null) {
                    for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                        ResXmlElement el = it.next();
                        if (el == null) continue;
                        String tag = el.getName();
                        if (!"activity".equals(tag) && !"activity-alias".equals(tag)) continue;

                        String cls = attrStr(el, AndroidManifest.ID_name, "name");
                        if (cls == null || cls.isEmpty()) continue;
                        if (cls.startsWith(".")) cls = pkgName + cls;

                        ResXmlAttribute expAttr = el.searchAttributeByResourceId(AndroidManifest.ID_exported);
                        boolean hasFilter = el.getElement("intent-filter") != null;
                        boolean exported = expAttr != null ? expAttr.getValueAsBoolean() : hasFilter;
                        if (exported) {
                            String perm = attrStr(el, 0x01010006, "permission");
                            String tagInfo = (perm == null || perm.isEmpty())
                                    ? cls + " [UNPROTECTED]"
                                    : cls + " [Perm: " + perm + "]";
                            activities.add(tagInfo);
                        }

                        for (Iterator<ResXmlElement> fi = el.getElements("intent-filter"); fi.hasNext(); ) {
                            ResXmlElement filter = fi.next();
                            for (Iterator<ResXmlElement> di = filter.getElements("data"); di.hasNext(); ) {
                                ResXmlElement data = di.next();
                                String scheme = attrStr(data, 0x01010027, "scheme");
                                if (scheme == null || scheme.isEmpty()) continue;
                                String host = attrStr(data, AndroidManifest.ID_host, "host");
                                String port = attrStr(data, 0x01010029, "port");
                                String path = attrStr(data, 0x0101002a, "path");
                                String prefix = attrStr(data, 0x0101002b, "pathPrefix");

                                StringBuilder uri = new StringBuilder(scheme).append("://");
                                if (host != null && !host.isEmpty()) {
                                    uri.append(host);
                                    if (port != null && !port.isEmpty()) uri.append(':').append(port);
                                }
                                if (path != null && !path.isEmpty()) uri.append(path);
                                else if (prefix != null && !prefix.isEmpty()) uri.append(prefix);
                                deepLinks.add(uri.toString());
                            }
                        }
                    }
                }
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
                return;
            }

            final String finalPkg = pkgName;
            final List<String> deepList = new ArrayList<>(deepLinks);
            AppExecutors.runOnUiIfAlive(activity, () -> {
                pm.dismiss();
                showPicker(activity, dialogUtil, finalPkg, activities, deepList);
            });
        });
    }

    private static void showPicker(
            MainActivity activity,
            DialogUtil dialogUtil,
            String pkgName,
            List<String> activities,
            List<String> deepLinks
    ) {
        if (activities.isEmpty() && deepLinks.isEmpty()) {
            Extensions.showMessage(activity, R.string.no_exported_intents_found);
            return;
        }
        List<String> rows = new ArrayList<>();
        List<String> targets = new ArrayList<>();
        List<Boolean> isUri = new ArrayList<>();

        for (String uri : deepLinks) {
            rows.add("[DeepLink] " + uri);
            targets.add(uri);
            isUri.add(true);
        }
        for (String cls : activities) {
            rows.add("[Activity] " + cls);
            int sp = cls.indexOf(" [");
            targets.add(sp > 0 ? cls.substring(0, sp) : cls);
            isUri.add(false);
        }

        MaterialAlertDialogBuilder builder = dialogUtil.getDialogBuilder()
                .setTitle(activity.getString(R.string.intent_deeplink_tester) + " (" + pkgName + ")")
                .setItems(rows.toArray(new String[0]), (d, which) -> {
                    String target = targets.get(which);
                    if (isUri.get(which)) {
                        promptLaunchDeepLink(activity, pkgName, target);
                    } else {
                        launchExportedActivity(activity, pkgName, target);
                    }
                })
                .setPositiveButton(android.R.string.ok, null);
        dialogUtil.styleAlertDialog(builder);
    }

    private static void promptLaunchDeepLink(MainActivity activity, String pkgName, String templateUri) {
        EditText et = new EditText(activity);
        et.setText(templateUri);
        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.test_deeplink_uri)
                .setView(et)
                .setNegativeButton(android.R.string.cancel, null)
                .setNeutralButton(android.R.string.copy, (d, w) -> CopyUtil.copyToClipboard(activity, et.getText().toString()))
                .setPositiveButton(R.string.launch, (d, w) -> {
                    String raw = et.getText().toString().trim();
                    if (raw.isEmpty()) return;
                    try {
                        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(raw));
                        if (!pkgName.isEmpty()) intent.setPackage(pkgName);
                        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        activity.startActivity(intent);
                    } catch (ActivityNotFoundException | SecurityException e) {
                        Extensions.showMessage(activity, e.getMessage());
                    }
                })
                .show();
    }

    private static void launchExportedActivity(MainActivity activity, String pkgName, String className) {
        try {
            Intent intent = new Intent();
            intent.setClassName(pkgName, className);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(intent);
        } catch (ActivityNotFoundException | SecurityException e) {
            Extensions.showMessage(activity, activity.getString(R.string.launch_failed_install_note, e.getMessage()));
        }
    }

    private static String attrStr(ResXmlElement el, int resId, String name) {
        ResXmlAttribute attr = el.searchAttributeByResourceId(resId);
        if (attr == null) attr = el.searchAttributeByName(name);
        return attr != null ? attr.getValueAsString() : null;
    }
}
