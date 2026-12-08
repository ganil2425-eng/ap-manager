package io.github.abdurazaaqmohammed.feature.files;

import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.File;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import io.github.abdurazaaqmohammed.MPManager.R;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * MT-style Empty Folder Cleaner: recursively finds empty subdirectories inside
 * the active pane's folder and deletes them safely bottom-up.
 */
public final class EmptyFolderCleanerDialog {

    private EmptyFolderCleanerDialog() {}

    public static void show(MainActivity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        File root = activity.lastPaneSelected == 1 ? activity.pane1Folder : activity.pane2Folder;
        if (root == null || !root.isDirectory()) {
            Extensions.showMessage(activity, R.string.no_files_found);
            return;
        }

        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText(activity.getString(R.string.empty_cleaner_scanning));

        AppExecutors.io().execute(() -> {
            List<File> emptyDirs = new ArrayList<>();
            Set<String> visited = new HashSet<>();
            collectEmptyBottomUp(root, root, emptyDirs, visited);

            AppExecutors.runOnUiIfAlive(activity, () -> {
                pm.dismiss();
                if (emptyDirs.isEmpty()) {
                    Extensions.showMessage(activity, R.string.empty_cleaner_none);
                    return;
                }
                showConfirmDialog(activity, emptyDirs);
            });
        });
    }

    /** Returns true if {@code dir} contains nothing (or only empty dirs). */
    private static boolean collectEmptyBottomUp(File root, File dir, List<File> out, Set<String> visited) {
        if (dir == null || !dir.isDirectory()) return false;
        try {
            if (!visited.add(dir.getCanonicalPath())) return false;
        } catch (Exception ignored) {
            return false;
        }
        File[] children = dir.listFiles();
        if (children == null) return false;

        boolean allChildrenEmptyDirs = true;
        for (File child : children) {
            if (child.isDirectory()) {
                if (!collectEmptyBottomUp(root, child, out, visited)) {
                    allChildrenEmptyDirs = false;
                }
            } else {
                allChildrenEmptyDirs = false;
            }
        }
        if (allChildrenEmptyDirs && !dir.equals(root)) {
            out.add(dir);
            return true;
        }
        return false;
    }

    private static void showConfirmDialog(MainActivity activity, List<File> emptyDirs) {
        StringBuilder preview = new StringBuilder();
        int cap = Math.min(30, emptyDirs.size());
        for (int i = 0; i < cap; i++) {
            preview.append("• ").append(emptyDirs.get(i).getPath()).append('\n');
        }
        if (emptyDirs.size() > cap) {
            preview.append("\n… +").append(emptyDirs.size() - cap).append(" more");
        }

        int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        TextView tv = new TextView(activity);
        tv.setText(preview.toString().trim());
        tv.setTextSize(12.5f);
        tv.setPadding(pad, pad / 2, pad, pad / 2);

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(tv);

        new MaterialAlertDialogBuilder(activity)
                .setTitle(activity.getString(R.string.empty_cleaner_confirm_title, emptyDirs.size()))
                .setView(scroll)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.delete, (d, w) -> {
                    AppExecutors.io().execute(() -> {
                        int deleted = 0;
                        // emptyDirs was collected bottom-up, so children precede parents.
                        for (File dir : emptyDirs) {
                            File[] rem = dir.listFiles();
                            if (rem != null && rem.length == 0 && dir.delete()) {
                                deleted++;
                            }
                        }
                        final int finalDeleted = deleted;
                        AppExecutors.runOnUiIfAlive(activity, () -> {
                            Extensions.showMessage(activity,
                                    activity.getString(R.string.empty_cleaner_deleted, finalDeleted));
                            activity.refreshAllPanes();
                        });
                    });
                })
                .show();
    }
}
