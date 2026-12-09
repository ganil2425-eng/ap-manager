package io.github.abdurazaaqmohammed.feature.files;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Storage integrity helpers: batch folder checksum manifest generation (.sha256 / .md5)
 * compatible with {@code ChecksumDialogs}, and stream-based ZIP/APK archive repair.
 */
public final class ArchiveRepairBatchChecksum {

    private ArchiveRepairBatchChecksum() {
    }

    public static void show(MainActivity activity) {
        if (activity == null) return;
        File dir = activity.lastPaneSelected == 1 ? activity.pane1Folder : activity.pane2Folder;
        if (dir == null || !dir.isDirectory()) {
            Extensions.showMessage(activity, R.string.folder_not_writable);
            return;
        }
        String[] actions = {
                activity.getString(R.string.batch_checksum_sha256),
                activity.getString(R.string.batch_checksum_md5),
                activity.getString(R.string.repair_zip_apk)
        };
        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.integrity_repair_tools)
                .setItems(actions, (d, which) -> {
                    switch (which) {
                        case 0:
                            generateFolderChecksums(activity, dir, "SHA-256", "CHECKSUMS.sha256");
                            break;
                        case 1:
                            generateFolderChecksums(activity, dir, "MD5", "CHECKSUMS.md5");
                            break;
                        case 2:
                            chooseArchiveToRepair(activity, dir);
                            break;
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private static void generateFolderChecksums(MainActivity activity, File dir, String alg, String outName) {
        File[] children = dir.listFiles();
        if (children == null || children.length == 0) {
            Extensions.showMessage(activity, R.string.no_files_found);
            return;
        }
        Arrays.sort(children, (a, b) -> a.getName().compareToIgnoreCase(b.getName()));
        ProgressManager pm = new ProgressManager(activity, true).show();
        AppExecutors.io().execute(() -> {
            StringBuilder sb = new StringBuilder();
            int count = 0;
            try {
                byte[] buf = new byte[65536];
                for (File f : children) {
                    if (!f.isFile()) continue;
                    String lower = f.getName().toLowerCase(Locale.ROOT);
                    if (lower.endsWith(".sha256") || lower.endsWith(".md5")) continue;
                    MessageDigest md = MessageDigest.getInstance(alg);
                    try (FileInputStream fis = new FileInputStream(f)) {
                        int n;
                        while ((n = fis.read(buf)) != -1) {
                            md.update(buf, 0, n);
                        }
                    }
                    byte[] dig = md.digest();
                    for (byte b : dig) sb.append(String.format(Locale.ROOT, "%02x", b));
                    sb.append("  ").append(f.getName()).append('\n');
                    count++;
                }
                File outFile = FileUtils.getUnusedFile(new File(dir, outName));
                try (FileOutputStream fos = new FileOutputStream(outFile)) {
                    fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                }
                pm.dismiss();
                final int finalCount = count;
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    Extensions.showMessage(activity, activity.getString(R.string.batch_checksum_done, finalCount, outFile.getName()));
                    activity.reloadCurrentFolder();
                });
            } catch (Exception e) {
                pm.dismiss();
                new ErrorUtil(activity).showError(e);
            }
        });
    }

    private static void chooseArchiveToRepair(MainActivity activity, File dir) {
        File[] files = dir.listFiles();
        List<File> archives = new ArrayList<>();
        if (files != null) {
            for (File f : files) {
                if (!f.isFile()) continue;
                String lower = f.getName().toLowerCase(Locale.ROOT);
                if (lower.endsWith(".zip") || lower.endsWith(".apk") || lower.endsWith(".apks")
                        || lower.endsWith(".xapk") || lower.endsWith(".jar")) {
                    archives.add(f);
                }
            }
        }
        if (archives.isEmpty()) {
            Extensions.showMessage(activity, R.string.no_archives_in_folder);
            return;
        }
        String[] names = new String[archives.size()];
        for (int i = 0; i < archives.size(); i++) names[i] = archives.get(i).getName();
        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.repair_zip_apk)
                .setItems(names, (d, which) -> repairZipStream(activity, archives.get(which)))
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private static void repairZipStream(MainActivity activity, File srcArchive) {
        ProgressManager pm = new ProgressManager(activity, true).show();
        AppExecutors.io().execute(() -> {
            String name = srcArchive.getName();
            int dot = name.lastIndexOf('.');
            String outName = (dot > 0 ? name.substring(0, dot) + "_repaired" + name.substring(dot) : name + "_repaired.zip");
            File outFile = FileUtils.getUnusedFile(new File(srcArchive.getParentFile(), outName));
            int recovered = 0;
            Set<String> seen = new HashSet<>();
            try (ZipOutputStream zos = new ZipOutputStream(new BufferedOutputStream(new FileOutputStream(outFile), 65536));
                 ZipInputStream zis = new ZipInputStream(new FileInputStream(srcArchive))) {
                byte[] buf = new byte[65536];
                while (true) {
                    ZipEntry entry;
                    try {
                        entry = zis.getNextEntry();
                    } catch (IOException corruptEntryEx) {
                        // Stop gracefully on truncated central directory / trailing garbage
                        break;
                    }
                    if (entry == null) break;
                    String entryName = entry.getName();
                    if (entryName == null) continue;
                    entryName = entryName.replace('\\', '/');
                    while (entryName.startsWith("/")) entryName = entryName.substring(1);
                    if (entryName.isEmpty() || entryName.startsWith("..") || entryName.contains("/../")
                            || entryName.endsWith("/..") || entryName.contains("..") || !seen.add(entryName)) {
                        continue;
                    }
                    try {
                        ZipEntry copy = new ZipEntry(entryName);
                        if (entry.getTime() >= 0) copy.setTime(entry.getTime());
                        zos.putNextEntry(copy);
                        if (!entry.isDirectory()) {
                            int n;
                            while ((n = zis.read(buf)) != -1) zos.write(buf, 0, n);
                        }
                        zos.closeEntry();
                        recovered++;
                    } catch (IOException partialEx) {
                        try { zos.closeEntry(); } catch (IOException ignored) {}
                        break;
                    }
                }
                pm.dismiss();
                final int finalRecovered = recovered;
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    Extensions.showMessage(activity,
                            activity.getString(R.string.repair_zip_done, finalRecovered, outFile.getName()));
                    activity.reloadCurrentFolder();
                });
            } catch (Exception e) {
                outFile.delete();
                pm.dismiss();
                new ErrorUtil(activity).showError(e);
            }
        });
    }
}
