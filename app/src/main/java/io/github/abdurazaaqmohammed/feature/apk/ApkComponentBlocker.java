package io.github.abdurazaaqmohammed.feature.apk;

import android.text.Editable;
import android.text.TextWatcher;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;

import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Interactive APK Manifest Component Blocker: lets users toggle
 * {@code android:enabled} on Activities, Services, BroadcastReceivers, and ContentProviders
 * inside an APK's binary {@code AndroidManifest.xml}.
 */
public final class ApkComponentBlocker {

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_ENABLED = 0x0101000e;

    private static final class ComponentEntry {
        final String tag;
        final String name;
        boolean enabled;

        ComponentEntry(String tag, String name, boolean enabled) {
            this.tag = tag;
            this.name = name;
            this.enabled = enabled;
        }
    }

    private ApkComponentBlocker() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText(activity.getString(R.string.loading));

        AppExecutors.io().execute(() -> {
            try {
                List<ComponentEntry> components = loadComponents(apk);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    if (components.isEmpty()) {
                        Extensions.showMessage(activity, R.string.no_files_found);
                        return;
                    }
                    showDialog(activity, dialogUtil, apk, components);
                });
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
            }
        });
    }

    private static List<ComponentEntry> loadComponents(File apk) throws Exception {
        List<ComponentEntry> out = new ArrayList<>();
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry entry = zip.getEntry("AndroidManifest.xml");
            if (entry == null) return out;
            try (InputStream is = zip.getInputStream(entry)) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n;
                while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
                AndroidManifestBlock manifest = AndroidManifestBlock.load(new ByteArrayInputStream(bos.toByteArray()));
                ResXmlElement app = manifest.getApplicationElement();
                if (app == null) return out;
                for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                    ResXmlElement el = it.next();
                    String tag = el.getName();
                    if (!"activity".equals(tag) && !"service".equals(tag)
                            && !"receiver".equals(tag) && !"provider".equals(tag)) {
                        continue;
                    }
                    ResXmlAttribute nameAttr = el.searchAttributeByResourceId(ATTR_NAME);
                    String name = nameAttr != null ? nameAttr.getValueAsString() : null;
                    if (name == null || name.isEmpty()) continue;
                    boolean enabled = true;
                    ResXmlAttribute enAttr = el.searchAttributeByResourceId(ATTR_ENABLED);
                    if (enAttr != null) {
                        try {
                            enabled = enAttr.getValueAsBoolean();
                        } catch (Exception ignored) {
                            enabled = !"false".equalsIgnoreCase(enAttr.getValueAsString());
                        }
                    }
                    out.add(new ComponentEntry(tag, name, enabled));
                }
            }
        }
        return out;
    }

    private static void showDialog(MainActivity activity, DialogUtil dialogUtil, File apk,
                                   List<ComponentEntry> components) {
        int pad = Math.round(14 * activity.getResources().getDisplayMetrics().density);
        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad / 2, pad, 0);

        EditText search = new EditText(activity);
        search.setHint(R.string.search);
        search.setSingleLine(true);
        root.addView(search);

        LinearLayout listContainer = new LinearLayout(activity);
        listContainer.setOrientation(LinearLayout.VERTICAL);
        List<CheckBox> boxes = new ArrayList<>(components.size());

        for (ComponentEntry c : components) {
            CheckBox cb = new CheckBox(activity);
            cb.setText("[" + c.tag + "] " + c.name);
            cb.setTextSize(12.5f);
            cb.setChecked(c.enabled);
            cb.setOnCheckedChangeListener((btn, checked) -> c.enabled = checked);
            boxes.add(cb);
            listContainer.addView(cb);
        }

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {
                String q = s == null ? "" : s.toString().trim().toLowerCase(Locale.ROOT);
                for (int i = 0; i < components.size(); i++) {
                    ComponentEntry c = components.get(i);
                    boolean match = q.isEmpty()
                            || c.name.toLowerCase(Locale.ROOT).contains(q)
                            || c.tag.toLowerCase(Locale.ROOT).contains(q);
                    boxes.get(i).setVisibility(match ? android.view.View.VISIBLE : android.view.View.GONE);
                }
            }
            @Override public void afterTextChanged(Editable s) {}
        });

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(listContainer);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(360 * activity.getResources().getDisplayMetrics().density)));

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle(R.string.component_blocker)
                .setView(root)
                .setNeutralButton("Privacy / Custom Patch", (d, w) -> {
                    String[] choices = {"Permission & Virtual Location Guard", "Custom Clean Patch (Malware-Free)"};
                    dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                            .setTitle("APK Privacy & Custom Tools")
                            .setItems(choices, (d2, which) -> {
                                if (which == 0) ApkPermissionPrivacyGuard.show(activity, dialogUtil, apk);
                                else CustomPatchManager.showForApk(activity, dialogUtil, apk);
                            })
                            .show());
                })
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.save, (d, w) -> applyChanges(activity, apk, components))
                .show());
    }

    private static void applyChanges(MainActivity activity, File apk, List<ComponentEntry> components) {
        SignWrapper.requireAuth(activity, sw -> {
            ProgressManager pm = new ProgressManager(activity, true).show();
            pm.setText(activity.getString(R.string.saving));
            AppExecutors.io().execute(() -> {
                File workDir = new File(activity.getCacheDir(), "compblock_" + System.nanoTime());
                File unsigned = null;
                try {
                    workDir.mkdirs();
                    Map<String, Boolean> desired = new HashMap<>();
                    for (ComponentEntry c : components) {
                        desired.put(c.tag + "#" + c.name, c.enabled);
                    }

                    AndroidManifestBlock manifest;
                    try (ZipFile zip = new ZipFile(apk)) {
                        ZipEntry entry = zip.getEntry("AndroidManifest.xml");
                        if (entry == null) throw new IllegalStateException("Missing AndroidManifest.xml");
                        try (InputStream is = zip.getInputStream(entry)) {
                            ByteArrayOutputStream bos = new ByteArrayOutputStream();
                            byte[] buf = new byte[16384];
                            int n;
                            while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
                            manifest = AndroidManifestBlock.load(new ByteArrayInputStream(bos.toByteArray()));
                        }
                    }

                    int changed = 0;
                    ResXmlElement app = manifest.getApplicationElement();
                    if (app != null) {
                        for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                            ResXmlElement el = it.next();
                            String tag = el.getName();
                            ResXmlAttribute nameAttr = el.searchAttributeByResourceId(ATTR_NAME);
                            String name = nameAttr != null ? nameAttr.getValueAsString() : null;
                            if (name == null) continue;
                            Boolean targetEnabled = desired.get(tag + "#" + name);
                            if (targetEnabled == null) continue;

                            boolean curEnabled = true;
                            ResXmlAttribute enAttr = el.searchAttributeByResourceId(ATTR_ENABLED);
                            if (enAttr != null) {
                                try {
                                    curEnabled = enAttr.getValueAsBoolean();
                                } catch (Exception ignored) {
                                    curEnabled = !"false".equalsIgnoreCase(enAttr.getValueAsString());
                                }
                            }
                            if (curEnabled != targetEnabled) {
                                el.getOrCreateAndroidAttribute("enabled", ATTR_ENABLED)
                                        .setValueAsBoolean(targetEnabled);
                                changed++;
                            }
                        }
                    }

                    if (changed == 0) {
                        pm.dismiss();
                        AppExecutors.runOnUiIfAlive(activity, () ->
                                Extensions.showMessage(activity, R.string.component_blocker_no_changes));
                        return;
                    }

                    File patchedManifest = new File(workDir, "AndroidManifest.xml");
                    manifest.refresh();
                    manifest.writeBytes(patchedManifest);

                    Map<String, File> replacements = new HashMap<>();
                    replacements.put("AndroidManifest.xml", patchedManifest);

                    String base = apk.getName().replaceFirst("(?i)\\.apk$", "");
                    unsigned = FileUtils.getUnusedFile(new File(apk.getParentFile(), base + "_comp.apk"));
                    ApkZipAlignUtil.rebuildApk(apk, unsigned, replacements, null, null, null);

                    File signed = FileUtils.getUnusedFile(new File(apk.getParentFile(), base + "_comp_signed.apk"));
                    sw.signApk(unsigned, signed);
                    unsigned.delete();
                    unsigned = null;

                    final int finalChanged = changed;
                    pm.dismiss();
                    AppExecutors.runOnUiIfAlive(activity, () -> {
                        Extensions.showMessage(activity, activity.getString(
                                R.string.component_blocker_saved, finalChanged, signed.getName()));
                        activity.refreshAllPanes();
                    });
                } catch (Exception e) {
                    if (unsigned != null && unsigned.exists()) unsigned.delete();
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                } finally {
                    deleteDir(workDir);
                }
            });
        });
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
