package io.github.abdurazaaqmohammed.feature.apk;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.graphics.Typeface;
import android.util.Base64;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import com.apmanager.app.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

import io.github.abdurazaaqmohammed.ui.editor.FilePickerDialog;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * Own-App Security Tool: computes SPKI SHA-256 certificate pins from a local
 * .cer/.pem/.apk certificate OR live TLS host and generates ready-to-use
 * network_security_config.xml + OkHttp CertificatePinner snippets.
 */
public final class SslPinGeneratorDialog {

    private SslPinGeneratorDialog() {}

    public static void show(AppCompatActivity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText hostEt = new EditText(activity);
        hostEt.setHint("Domain for TLS pin (e.g. api.example.com or host:443)");
        hostEt.setSingleLine(true);
        root.addView(hostEt);

        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, Math.round(4 * d), 0, Math.round(6 * d));

        Button btnFetch = new Button(activity, null, android.R.attr.buttonStyleSmall);
        btnFetch.setText("Fetch Live TLS Pins");
        btnFetch.setAllCaps(false);
        row.addView(btnFetch);

        Button btnPickCert = new Button(activity, null, android.R.attr.buttonStyleSmall);
        btnPickCert.setText("Pick .cer/.pem/.apk");
        btnPickCert.setAllCaps(false);
        row.addView(btnPickCert);
        root.addView(row);

        TextView outTv = new TextView(activity);
        outTv.setTypeface(Typeface.MONOSPACE);
        outTv.setTextSize(11.5f);
        outTv.setTextIsSelectable(true);
        outTv.setText("Enter your API domain OR pick a .cer / .pem / .apk file to generate SHA-256 SPKI pins + network_security_config.xml.");
        ScrollView sv = new ScrollView(activity);
        sv.addView(outTv);
        root.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(320 * d)));

        btnFetch.setOnClickListener(v -> {
            String rawHost = hostEt.getText().toString().trim();
            if (rawHost.isEmpty()) {
                Extensions.showMessage(activity, "Enter a hostname first.");
                return;
            }
            outTv.setText("Connecting via TLS to " + rawHost + "...");
            AppExecutors.io().execute(() -> {
                String res = inspectLiveHost(rawHost);
                AppExecutors.runOnUiIfAlive(activity, () -> outTv.setText(res));
            });
        });

        btnPickCert.setOnClickListener(v -> {
            FilePickerDialog.Properties props = new FilePickerDialog.Properties();
            props.selection_mode = FilePickerDialog.SINGLE_MODE;
            props.selection_type = FilePickerDialog.FILE_SELECT;
            props.extensions = new String[]{"cer", ".cer", "pem", ".pem", "crt", ".crt", "der", ".der", "apk", ".apk"};
            FilePickerDialog picker = new FilePickerDialog(activity, props);
            picker.setTitle("Pick Certificate or APK");
            picker.setDialogSelectionListener(files -> {
                if (files == null || files.length == 0) return;
                File f = new File(files[0]);
                outTv.setText("Reading certificate from " + f.getName() + "...");
                AppExecutors.io().execute(() -> {
                    String res = inspectLocalFile(activity, f);
                    AppExecutors.runOnUiIfAlive(activity, () -> outTv.setText(res));
                });
            });
            picker.show();
        });

        new MaterialAlertDialogBuilder(activity)
                .setTitle("SSL Pin & NetworkSecConfig Generator")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(android.R.string.copy, (dlg, w) -> {
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("SSL Pin Output", outTv.getText().toString()));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                })
                .show();
    }

    private static String inspectLiveHost(String input) {
        String clean = input.replaceFirst("^https?://", "");
        int sl = clean.indexOf('/');
        if (sl >= 0) clean = clean.substring(0, sl);
        String host = clean;
        int port = 443;
        int col = clean.lastIndexOf(':');
        if (col > 0) {
            host = clean.substring(0, col);
            port = Integer.parseInt(clean.substring(col + 1));
        }

        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        try (SSLSocket socket = (SSLSocket) factory.createSocket(host, port)) {
            socket.setSoTimeout(8000);
            socket.startHandshake();
            SSLSession session = socket.getSession();
            Certificate[] chain = session.getPeerCertificates();
            List<X509Certificate> certs = new ArrayList<>();
            for (Certificate c : chain) {
                if (c instanceof X509Certificate x) certs.add(x);
            }
            return formatCertOutput(host, certs);
        } catch (Exception e) {
            return "TLS Error (" + host + ":" + port + "): " + e.getMessage();
        }
    }

    @SuppressWarnings("deprecation")
    private static String inspectLocalFile(Context ctx, File f) {
        try {
            List<X509Certificate> certs = new ArrayList<>();
            if (f.getName().toLowerCase(Locale.ROOT).endsWith(".apk")) {
                PackageInfo pi = ctx.getPackageManager().getPackageArchiveInfo(
                        f.getAbsolutePath(), PackageManager.GET_SIGNATURES);
                if (pi == null || pi.signatures == null || pi.signatures.length == 0) {
                    return "No v1 X509 signing cert found via PackageManager in " + f.getName();
                }
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                for (Signature sig : pi.signatures) {
                    certs.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(sig.toByteArray())));
                }
                return formatCertOutput("your-api.example.com", certs);
            }
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            try (FileInputStream fis = new FileInputStream(f)) {
                for (Certificate c : cf.generateCertificates(fis)) {
                    if (c instanceof X509Certificate x) certs.add(x);
                }
            }
            return formatCertOutput("your-api.example.com", certs);
        } catch (Exception e) {
            return "Certificate parse error: " + e.getMessage();
        }
    }

    private static String formatCertOutput(String host, List<X509Certificate> certs) throws Exception {
        if (certs.isEmpty()) return "No X.509 certificates found.";
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        StringBuilder sb = new StringBuilder();
        List<String> spkiPins = new ArrayList<>();

        for (int i = 0; i < certs.size(); i++) {
            X509Certificate c = certs.get(i);
            byte[] spki = c.getPublicKey().getEncoded();
            String pin = "sha256/" + Base64.encodeToString(sha256.digest(spki), Base64.NO_WRAP);
            spkiPins.add(pin);
            byte[] certSha256 = sha256.digest(c.getEncoded());
            byte[] certSha1 = sha1.digest(c.getEncoded());
            sb.append("[").append(i).append("] Subject: ").append(c.getSubjectX500Principal().getName()).append('\n');
            sb.append("    Issuer:  ").append(c.getIssuerX500Principal().getName()).append('\n');
            sb.append("    Expires: ").append(c.getNotAfter()).append('\n');
            sb.append("    SPKI:    ").append(pin).append('\n');
            sb.append("    CertSHA1:").append(hex(certSha1)).append('\n');
            sb.append("    Cert256: ").append(hex(certSha256)).append("\n\n");
        }

        sb.append("=== res/xml/network_security_config.xml ===\n");
        sb.append("<network-security-config>\n");
        sb.append("  <domain-config cleartextTrafficPermitted=\"false\">\n");
        sb.append("    <domain includeSubdomains=\"true\">").append(host).append("</domain>\n");
        sb.append("    <pin-set>\n");
        for (String pin : spkiPins) {
            sb.append("      <pin digest=\"SHA-256\">").append(pin.substring(7)).append("</pin>\n");
        }
        sb.append("      <!-- Add a backup pin before releasing! -->\n");
        sb.append("    </pin-set>\n");
        sb.append("  </domain-config>\n");
        sb.append("</network-security-config>\n\n");

        sb.append("=== OkHttp CertificatePinner ===\n");
        sb.append("CertificatePinner.Builder()\n");
        for (String pin : spkiPins) {
            sb.append("  .add(\"").append(host).append("\", \"").append(pin).append("\")\n");
        }
        sb.append("  .build()\n");
        return sb.toString();
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format(Locale.ROOT, "%02X", x & 0xFF));
        return sb.toString();
    }
}
