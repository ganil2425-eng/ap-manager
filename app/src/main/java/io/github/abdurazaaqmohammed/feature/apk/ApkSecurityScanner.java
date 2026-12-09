package io.github.abdurazaaqmohammed.feature.apk;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.widget.ScrollView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.dexbacked.reference.DexBackedStringReference;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;
import io.github.abdurazaaqmohammed.util.io.ProgressManager;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.misc.ErrorUtil;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Static APK Security, Manifest & Secret Scanner.
 *
 * <p>Audits {@code AndroidManifest.xml} flags, unprotected exported components,
 * high-risk permissions, hardcoded secrets/API keys/cleartext endpoints in DEX string pools,
 * and anti-tamper indicators.
 */
public final class ApkSecurityScanner {

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_PERMISSION = 0x01010006;
    private static final int ATTR_DEBUGGABLE = 0x0101000f;
    private static final int ATTR_EXPORTED = 0x01010010;
    private static final int ATTR_ALLOW_BACKUP = 0x01010280;
    private static final int ATTR_CLEARTEXT = 0x010104ec;

    private static final Pattern GOOGLE_API_KEY = Pattern.compile("AIza[0-9A-Za-z_-]{35}");
    private static final Pattern AWS_ACCESS_KEY = Pattern.compile("AKIA[0-9A-Z]{16}");
    private static final Pattern FIREBASE_URL = Pattern.compile("https://[a-zA-Z0-9-]+\\.firebaseio\\.com");
    private static final Pattern JWT_TOKEN = Pattern.compile("eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{8,}");
    private static final Pattern PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----");

    private static final String[] RISKY_PERMS = {
            "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE",
            "READ_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "RECORD_AUDIO",
            "ACCESS_FINE_LOCATION", "MANAGE_EXTERNAL_STORAGE"
    };

    private ApkSecurityScanner() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil, File apk) {
        if (activity == null || apk == null || !apk.isFile()) return;
        ProgressManager pm = new ProgressManager(activity, true).show();
        pm.setText(activity.getString(R.string.security_scan_running));

        AppExecutors.io().execute(() -> {
            try {
                String report = scan(apk);
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    TextView tv = new TextView(activity);
                    tv.setText(report);
                    tv.setTextIsSelectable(true);
                    tv.setTextSize(12.5f);
                    tv.setTypeface(Typeface.MONOSPACE);
                    int pad = Math.round(16 * activity.getResources().getDisplayMetrics().density);
                    tv.setPadding(pad, pad, pad, pad);
                    ScrollView scroll = new ScrollView(activity);
                    scroll.addView(tv);
                    dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                            .setTitle(R.string.security_scan_title)
                            .setView(scroll)
                            .setNegativeButton(android.R.string.ok, null)
                            .setNeutralButton(android.R.string.copy, (d, w) -> {
                                ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                                if (cm != null) {
                                    cm.setPrimaryClip(ClipData.newPlainText("APK Security Report", report));
                                    Extensions.showMessage(activity, R.string.copied);
                                }
                            })
                            .show());
                });
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(activity, () -> {
                    pm.dismiss();
                    new ErrorUtil(activity).showError(e);
                });
            }
        });
    }

    public static String scan(File apk) throws Exception {
        StringBuilder sb = new StringBuilder();
        int riskScore = 0;

        sb.append("=== APK SECURITY & SECRET AUDIT ===\n");
        sb.append("File: ").append(apk.getName()).append('\n');

        // 1. Manifest Audit
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry manEntry = zip.getEntry("AndroidManifest.xml");
            if (manEntry != null) {
                try (InputStream is = zip.getInputStream(manEntry)) {
                    ByteArrayOutputStream bos = new ByteArrayOutputStream();
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
                    AndroidManifestBlock manifest = AndroidManifestBlock.load(new ByteArrayInputStream(bos.toByteArray()));

                    sb.append("Package: ").append(manifest.getPackageName()).append("\n\n");
                    sb.append("[Manifest Flags]\n");

                    ResXmlElement app = manifest.getApplicationElement();
                    if (app != null) {
                        boolean debuggable = getBoolAttr(app, ATTR_DEBUGGABLE, false);
                        boolean allowBackup = getBoolAttr(app, ATTR_ALLOW_BACKUP, true);
                        boolean cleartext = getBoolAttr(app, ATTR_CLEARTEXT, false);

                        if (debuggable) {
                            riskScore += 25;
                            sb.append("â€¢ [HIGH] android:debuggable=\"true\"\n");
                        }
                        if (allowBackup) {
                            riskScore += 10;
                            sb.append("â€¢ [MED] android:allowBackup=\"true\"\n");
                        }
                        if (cleartext) {
                            riskScore += 15;
                            sb.append("â€¢ [MED] android:usesCleartextTraffic=\"true\"\n");
                        }
                        if (!debuggable && !allowBackup && !cleartext) {
                            sb.append("â€¢ OK (no risky application flags)\n");
                        }

                        List<String> unprotectedExported = new ArrayList<>();
                        String[] compTags = {"activity", "service", "receiver", "provider"};
                        for (String tag : compTags) {
                            for (Iterator<ResXmlElement> it = app.getElements(); it.hasNext(); ) {
                                ResXmlElement el = it.next();
                                if (!tag.equals(el.getName())) continue;
                                boolean hasFilter = el.getElements("intent-filter").hasNext();
                                boolean exported = getBoolAttr(el, ATTR_EXPORTED, hasFilter);
                                ResXmlAttribute perm = el.searchAttributeByResourceId(ATTR_PERMISSION);
                                if (exported && (perm == null || perm.getValueAsString() == null || perm.getValueAsString().isEmpty())) {
                                    ResXmlAttribute nameAttr = el.searchAttributeByResourceId(ATTR_NAME);
                                    String cname = nameAttr != null ? nameAttr.getValueAsString() : tag;
                                    unprotectedExported.add(tag + ": " + cname);
                                }
                            }
                        }
                        sb.append("\n[Unprotected Exported Components: ").append(unprotectedExported.size()).append("]\n");
                        if (!unprotectedExported.isEmpty()) riskScore += Math.min(20, unprotectedExported.size() * 3);
                        for (int i = 0; i < Math.min(12, unprotectedExported.size()); i++) {
                            sb.append("â€¢ ").append(unprotectedExported.get(i)).append('\n');
                        }
                        if (unprotectedExported.size() > 12) {
                            sb.append("  ... +").append(unprotectedExported.size() - 12).append(" more\n");
                        }
                    }

                    List<String> foundRiskyPerms = new ArrayList<>();
                    for (Iterator<ResXmlElement> it = manifest.getManifestElement().getElements(); it.hasNext(); ) {
                        ResXmlElement el = it.next();
                        if (!"uses-permission".equals(el.getName())) continue;
                        ResXmlAttribute nameAttr = el.searchAttributeByResourceId(ATTR_NAME);
                        String p = nameAttr != null ? nameAttr.getValueAsString() : null;
                        if (p == null) continue;
                        for (String rp : RISKY_PERMS) {
                            if (p.endsWith(rp)) {
                                foundRiskyPerms.add(p);
                                break;
                            }
                        }
                    }
                    sb.append("\n[High-Risk Permissions: ").append(foundRiskyPerms.size()).append("]\n");
                    if (foundRiskyPerms.isEmpty()) {
                        sb.append("â€¢ None flagged\n");
                    } else {
                        riskScore += Math.min(15, foundRiskyPerms.size() * 3);
                        for (String p : foundRiskyPerms) sb.append("â€¢ ").append(p).append('\n');
                    }
                }
            }
        }

        // 2. DEX String Secrets & Anti-Tamper Indicators
        Set<String> secrets = new LinkedHashSet<>();
        Set<String> cleartextUrls = new LinkedHashSet<>();
        Set<String> antiTamper = new LinkedHashSet<>();

        try {
            MultiDexContainer<? extends DexBackedDexFile> container =
                    DexFileFactory.loadDexContainer(apk, Opcodes.getDefault());
            for (String entryName : container.getDexEntryNames()) {
                MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
                if (entry == null) continue;
                DexBackedDexFile dex = entry.getDexFile();
                for (DexBackedStringReference sr : dex.getStringReferences()) {
                    String s = sr.getString();
                    if (s == null || s.length() < 6 || s.length() > 512) continue;
                    collectMatches(GOOGLE_API_KEY, "Google API Key", s, secrets, 25);
                    collectMatches(AWS_ACCESS_KEY, "AWS Key", s, secrets, 25);
                    collectMatches(FIREBASE_URL, "Firebase RTDB", s, secrets, 25);
                    collectMatches(JWT_TOKEN, "JWT", s, secrets, 25);
                    collectMatches(PRIVATE_KEY, "Private Key", s, secrets, 25);

                    if (cleartextUrls.size() < 20 && s.startsWith("http://")
                            && !s.startsWith("http://schemas.android.com")
                            && !s.startsWith("http://www.w3.org")
                            && !s.startsWith("http://localhost")
                            && !s.startsWith("http://127.0.0.1")) {
                        cleartextUrls.add(s);
                    }
                    String lower = s.toLowerCase(Locale.ROOT);
                    if (antiTamper.size() < 15) {
                        if (lower.contains("frida") || lower.contains("xposed")
                                || lower.contains("magisk") || lower.equals("/system/bin/su")
                                || lower.equals("ptrace")) {
                            antiTamper.add(s);
                        }
                    }
                }
            }
        } catch (Exception e) {
            sb.append("\n[DEX Scan Error] ").append(e.getMessage()).append('\n');
        }

        if (!secrets.isEmpty()) riskScore += Math.min(30, secrets.size() * 10);
        if (!cleartextUrls.isEmpty()) riskScore += 10;

        sb.append("\n[Potential Hardcoded Secrets: ").append(secrets.size()).append("]\n");
        if (secrets.isEmpty()) sb.append("â€¢ None detected\n");
        else for (String sec : secrets) sb.append("â€¢ ").append(sec).append('\n');

        sb.append("\n[Cleartext HTTP Endpoints (sample): ").append(cleartextUrls.size()).append("]\n");
        if (cleartextUrls.isEmpty()) sb.append("â€¢ None detected\n");
        else for (String u : cleartextUrls) sb.append("â€¢ ").append(u).append('\n');

        sb.append("\n[Anti-Tamper / Root / Hook Strings: ").append(antiTamper.size()).append("]\n");
        if (antiTamper.isEmpty()) sb.append("â€¢ None detected\n");
        else for (String at : antiTamper) sb.append("â€¢ ").append(at).append('\n');

        riskScore = Math.min(100, riskScore);
        sb.append("\nOverall Audit Score: ").append(riskScore).append("/100");
        return sb.toString();
    }

    private static void collectMatches(Pattern p, String label, String input, Set<String> out, int limit) {
        if (out.size() >= limit) return;
        Matcher m = p.matcher(input);
        if (m.find()) {
            String val = m.group();
            if (val.length() > 44) val = val.substring(0, 41) + "...";
            out.add(label + ": " + val);
        }
    }

    private static boolean getBoolAttr(ResXmlElement el, int attrId, boolean fallback) {
        ResXmlAttribute attr = el.searchAttributeByResourceId(attrId);
        if (attr == null) return fallback;
        try {
            return attr.getValueAsBoolean();
        } catch (Exception ignored) {
            String v = attr.getValueAsString();
            if ("true".equalsIgnoreCase(v)) return true;
            if ("false".equalsIgnoreCase(v)) return false;
            return fallback;
        }
    }
}
