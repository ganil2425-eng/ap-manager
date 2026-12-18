package io.github.ap_manager.feature.files;

import android.text.format.Formatter;
import android.view.View;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.apmanager.app.R;
import io.github.ap_manager.ui.main.MainActivity;
import io.github.ap_manager.util.io.FileUtils;
import io.github.ap_manager.util.io.ProgressManager;
import io.github.ap_manager.util.misc.AppExecutors;
import io.github.ap_manager.util.nativecore.RustFastCore;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * MT-style Duplicate File Finder: scans the active folder (or both panes)
 * using file-size bucketing followed by SHA-256 verification.
 */
public final class DuplicateFinderDialog {

    private DuplicateFinderDialog() {}

    public static void show(MainActivity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        File activeRoot = activity.lastPaneSelected == 1 ? activity.pane1Folder : activity.pane2Folder;
        File otherRoot = activity.lastPaneSelected == 1 ? activity.pane2Folder : activity.pane1Folder;
        if (activeRoot == null || !activeRoot.isDirectory()) {
            Extensions.showMessage(activity, R.string.no_files_found);
            return;
        }

        List<File> roots = new ArrayList<>();
        roots.add(activeRoot);
        if (otherRoot != null && otherRoot.isDirectory() && !otherRoot.equals(activeRoot)) {
            String[] choices = {
                    activity.getString(R.string.dup_scan_current_pane, activeRoot.getName()),
                    activity.getString(R.string.dup_scan_both_panes)
            };
            new MaterialAlertDialogBuilder(activity)
                    .setTitle(R.string.duplicate_finder)
                    .setItems(choices, (d, which) -> {
                        if (which == 1) roots.add(otherRoot);
                        startScan(activity, roots);
                    })
                    .setNegativeButton(android.R.string.cancel, null)
                    .show();
        } else {
            startScan(activity, roots);
        }
    }

    private static void startScan(MainActivity activity, List<File> roots) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText(activity.getString(R.string.dup_scanning));

        AppExecutors.io().execute(() -> {
            Map<Long, List<File>> bySize = new HashMap<>();
            Set<String> visitedCanonical = new HashSet<>();
            Deque<File> stack = new ArrayDeque<>(roots);

            while (!stack.isEmpty()) {
                File dir = stack.pop();
                if (dir == null || !dir.isDirectory()) continue;
                try {
                    if (!visitedCanonical.add(dir.getCanonicalPath())) continue;
                } catch (Exception ignored) {
                    continue;
                }
                File[] children = dir.listFiles();
                if (children == null) continue;
                for (File child : children) {
                    if (child.isDirectory()) {
                        stack.push(child);
                    } else if (child.isFile() && child.length() > 0) {
                        bySize.computeIfAbsent(child.length(), k -> new ArrayList<>()).add(child);
                    }
                }
            }

            Map<String, List<File>> dupGroups = new LinkedHashMap<>();
            for (Map.Entry<Long, List<File>> entry : bySize.entrySet()) {
                List<File> group = entry.getValue();
                if (group.size() < 2) continue;
                // Stage 2: fast 16 KiB head+tail Rust fingerprint to skip hashing non-duplicates
                List<File> filteredGroup = group;
                if (RustFastCore.isAvailable() && group.size() >= 2) {
                    Map<String, List<File>> byQuick = new LinkedHashMap<>();
                    for (File f : group) {
                        String qfp = RustFastCore.dupFingerprint(f, false);
                        if (qfp != null) {
                            byQuick.computeIfAbsent(qfp, k -> new ArrayList<>()).add(f);
                        }
                    }
                    filteredGroup = new ArrayList<>();
                    for (List<File> qg : byQuick.values()) {
                        if (qg.size() >= 2) filteredGroup.addAll(qg);
                    }
                    if (filteredGroup.size() < 2) continue;
                }
                Map<String, List<File>> byHash = new LinkedHashMap<>();
                for (File f : filteredGroup) {
                    String hash = RustFastCore.dupFingerprint(f, true);
                    if (hash == null) hash = sha256(f);
                    if (hash != null) {
                        byHash.computeIfAbsent(hash, k -> new ArrayList<>()).add(f);
                    }
                }
                for (Map.Entry<String, List<File>> he : byHash.entrySet()) {
                    if (he.getValue().size() >= 2) {
                        dupGroups.put(he.getKey(), he.getValue());
                    }
                }
            }

            AppExecutors.runOnUiIfAlive(activity, () -> {
                pm.dismiss();
                showResultsDialog(activity, dupGroups);
            });
        });
    }

    private static void showResultsDialog(MainActivity activity, Map<String, List<File>> dupGroups) {
        if (dupGroups.isEmpty()) {
            Extensions.showMessage(activity, R.string.dup_none_found);
            return;
        }

        int pad = Math.round(14 * activity.getResources().getDisplayMetrics().density);
        LinearLayout container = new LinearLayout(activity);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, pad / 2, pad, pad / 2);

        List<CheckBox> boxes = new ArrayList<>();
        List<File> files = new ArrayList<>();
        long reclaimable = 0;

        int groupIndex = 1;
        for (List<File> group : dupGroups.values()) {
            long size = group.get(0).length();
            TextView header = new TextView(activity);
            header.setText(activity.getString(R.string.dup_group_header,
                    groupIndex++, group.size(), Formatter.formatFileSize(activity, size)));
            header.setPadding(0, pad / 2, 0, pad / 4);
            header.setTextSize(13f);
            header.setTypeface(null, android.graphics.Typeface.BOLD);
            container.addView(header);

            for (int i = 0; i < group.size(); i++) {
                File f = group.get(i);
                CheckBox cb = new CheckBox(activity);
                cb.setText(f.getPath());
                cb.setTextSize(12f);
                // Keep the first copy unchecked by default; pre-select extra duplicates.
                cb.setChecked(i > 0);
                if (i > 0) reclaimable += size;
                boxes.add(cb);
                files.add(f);
                container.addView(cb);
            }
        }

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(container);

        String title = activity.getString(R.string.dup_results_title,
                dupGroups.size(), Formatter.formatFileSize(activity, reclaimable));

        new MaterialAlertDialogBuilder(activity)
                .setTitle(title)
                .setView(scroll)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.delete, (d, w) -> {
                    List<File> toDelete = new ArrayList<>();
                    for (int i = 0; i < boxes.size(); i++) {
                        if (boxes.get(i).isChecked()) toDelete.add(files.get(i));
                    }
                    if (toDelete.isEmpty()) return;
                    AppExecutors.io().execute(() -> {
                        int deleted = 0;
                        for (File target : toDelete) {
                            try {
                                if (target.delete() || FileUtils.deleteTree(target, null)) deleted++;
                            } catch (Exception ignored) {
                            }
                        }
                        final int finalDeleted = deleted;
                        AppExecutors.runOnUiIfAlive(activity, () -> {
                            Extensions.showMessage(activity,
                                    activity.getString(R.string.dup_deleted_count, finalDeleted));
                            activity.refreshAllPanes();
                        });
                    });
                })
                .show();
    }

    private static String sha256(File file) {
        try (InputStream is = new FileInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) != -1) {
                md.update(buf, 0, n);
            }
            byte[] digest = md.digest();
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }
}
