package io.github.abdurazaaqmohammed.feature.apk;

import android.content.Context;
import android.util.Base64;

import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.MultiDexContainer;
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;
import com.reandroid.arsc.value.ValueType;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import io.github.abdurazaaqmohammed.util.io.FileUtils;
import io.github.abdurazaaqmohammed.utils.ApkZipAlignUtil;
import io.github.abdurazaaqmohammed.utils.CertUtil;

/**
 * MT Manager-style APK Signature Kill (PMS Hook) engine.
 *
 * <p>Extracts the original developer's X.509 certificate from the APK, lifts
 * {@code mpmanager.sigkill.*} from MP-Manager's own dex into a new {@code classesN.dex},
 * registers {@code SigKillProvider} in {@code AndroidManifest.xml} with max initOrder,
 * and rebuilds a zipaligned APK ready for re-signing.
 */
public final class ApkSignatureKillEngine {

    private static final String PROVIDER_CLASS = "mpmanager.sigkill.SigKillProvider";
    private static final String PROVIDER_DESCRIPTOR = "Lmpmanager/sigkill/SigKillProvider;";
    private static final String PACKAGE_PREFIX = "Lmpmanager/sigkill/";
    private static final String AUTHORITY_SUFFIX = ".mpmanager.sigkill";
    private static final String META_ORIG_SIG = "mpmanager.orig_sig";
    private static final String META_ORIG_APK_REDIRECT = "mpmanager.orig_apk_redirect";
    private static final String ORIG_APK_ASSET_ENTRY = "assets/mp_orig.apk";
    private static final String MANIFEST_ENTRY = "AndroidManifest.xml";

    private static final int ATTR_NAME = 0x01010003;
    private static final int ATTR_VALUE = 0x01010024;
    private static final int ATTR_EXPORTED = 0x01010010;
    private static final int ATTR_MULTIPROCESS = 0x01010013;
    private static final int ATTR_AUTHORITIES = 0x01010018;
    private static final int ATTR_INIT_ORDER = 0x01010366;

    private ApkSignatureKillEngine() {}

    public static File killSignatureVerification(Context context, File inputApk) throws Exception {
        return killSignatureVerification(context, inputApk, false);
    }

    public static File killSignatureVerification(Context context, File inputApk, boolean enhancedOrigApk) throws Exception {
        return killSignatureVerificationFromOriginal(context, inputApk, inputApk, enhancedOrigApk);
    }

    /**
     * Injects SigKillHook into {@code targetApk} using the original signing certificate
     * extracted from {@code originalSignedApk} (allowing callers such as the PairIP cleaner
     * to patch DEX/Manifest first and still preserve the original Play Store certificate).
     */
    public static File killSignatureVerificationFromOriginal(
            Context context, File originalSignedApk, File targetApk, boolean enhancedOrigApk) throws Exception {
        if (context == null || originalSignedApk == null || !originalSignedApk.isFile()
                || targetApk == null || !targetApk.isFile()) {
            throw new IOException("Invalid APK file");
        }
        List<X509Certificate> certs = CertUtil.getCertificatesUnverified(originalSignedApk);
        if (certs == null || certs.isEmpty()) {
            certs = CertUtil.getCertificates(originalSignedApk);
        }
        if (certs == null || certs.isEmpty()) {
            return null;
        }
        String certB64 = Base64.encodeToString(certs.get(0).getEncoded(), Base64.NO_WRAP);

        String selfApkPath = context.getApplicationInfo().sourceDir;
        if (selfApkPath == null) {
            throw new IOException("Cannot locate AP Manager APK");
        }
        File ownApk = new File(selfApkPath);

        File workDir = new File(context.getCacheDir(), "sigkill_" + System.nanoTime());
        if (!workDir.mkdirs() && !workDir.isDirectory()) {
            throw new IOException("Cannot create temp directory");
        }
        try {
            File hookDex = buildHookDex(ownApk, workDir);
            File patchedManifest = patchManifest(targetApk, certB64, enhancedOrigApk, new File(workDir, MANIFEST_ENTRY));
            String nextDex = DocumentsProviderInjector.nextDexName(targetApk);

            Map<String, File> replacements = new HashMap<>();
            Map<String, File> additions = new HashMap<>();
            replacements.put(MANIFEST_ENTRY, patchedManifest);
            additions.put(nextDex, hookDex);
            if (enhancedOrigApk) {
                additions.put(ORIG_APK_ASSET_ENTRY, originalSignedApk);
            }

            String base = targetApk.getName().replaceFirst("(?i)\\.apk$", "");
            File outApk = FileUtils.getUnusedFile(new File(targetApk.getParentFile(),
                    base + (enhancedOrigApk ? "_sigkill_enhanced.apk" : "_sigkill.apk")));
            java.util.Set<String> staleSigs = collectStaleSigEntries(targetApk);
            ApkZipAlignUtil.rebuildApk(targetApk, outApk, replacements, null, additions, staleSigs);
            return outApk;
        } finally {
            deleteDir(workDir);
        }
    }

    private static java.util.Set<String> collectStaleSigEntries(File apk) {
        java.util.Set<String> skip = new java.util.HashSet<>();
        try (ZipFile zf = new ZipFile(apk)) {
            java.util.Enumeration<? extends ZipEntry> entries = zf.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                String n = e.getName();
                if (n != null && n.startsWith("META-INF/")
                        && (n.endsWith(".SF") || n.endsWith(".RSA") || n.endsWith(".DSA")
                        || n.endsWith(".EC") || "META-INF/MANIFEST.MF".equals(n))) {
                    skip.add(n);
                }
            }
        } catch (Exception ignored) {
        }
        return skip;
    }

    private static File buildHookDex(File ownApk, File workDir) throws IOException {
        List<ClassDef> classes = new ArrayList<>();
        MultiDexContainer<? extends DexBackedDexFile> container =
                DexFileFactory.loadDexContainer(ownApk, null);
        Opcodes detectedOpcodes = null;
        for (String entryName : container.getDexEntryNames()) {
            MultiDexContainer.DexEntry<? extends DexBackedDexFile> entry = container.getEntry(entryName);
            if (entry == null) continue;
            for (ClassDef cd : entry.getDexFile().getClasses()) {
                if (cd.getType().startsWith(PACKAGE_PREFIX)) {
                    classes.add(cd);
                    if (detectedOpcodes == null) {
                        detectedOpcodes = entry.getDexFile().getOpcodes();
                    }
                }
            }
        }
        boolean hasProvider = false;
        for (ClassDef cd : classes) {
            if (PROVIDER_DESCRIPTOR.equals(cd.getType())) {
                hasProvider = true;
                break;
            }
        }
        if (!hasProvider) {
            throw new IOException(PROVIDER_CLASS + " is missing from AP Manager dex");
        }
        DexPool pool = new DexPool(detectedOpcodes != null ? detectedOpcodes : Opcodes.getDefault());
        for (ClassDef cd : classes) pool.internClass(cd);
        MemoryDataStore store = new MemoryDataStore();
        pool.writeTo(store);
        File out = new File(workDir, "sigkill.dex");
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(Arrays.copyOf(store.getData(), store.getSize()));
        }
        return out;
    }

    private static File patchManifest(File apk, String certB64, boolean enhancedOrigApk, File out) throws IOException {
        AndroidManifestBlock manifest;
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry entry = zip.getEntry(MANIFEST_ENTRY);
            if (entry == null) throw new IOException("APK has no " + MANIFEST_ENTRY);
            try (InputStream is = zip.getInputStream(entry)) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n;
                while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
                manifest = AndroidManifestBlock.load(new ByteArrayInputStream(bos.toByteArray()));
            }
        }
        String pkg = manifest.getPackageName();
        if (pkg == null || pkg.isEmpty()) {
            throw new IOException("APK has no readable package name");
        }
        String authority = pkg + AUTHORITY_SUFFIX;
        ResXmlElement application = manifest.getOrCreateApplicationElement();

        ResXmlElement existingProvider = null;
        for (Iterator<ResXmlElement> it = application.getElements(); it.hasNext(); ) {
            ResXmlElement child = it.next();
            if ("provider".equals(child.getName())) {
                ResXmlAttribute attr = child.searchAttributeByResourceId(ATTR_AUTHORITIES);
                if (attr != null && authority.equals(attr.getValueAsString())) {
                    existingProvider = child;
                    break;
                }
            }
        }
        if (existingProvider == null) {
            existingProvider = application.newElement("provider");
            existingProvider.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(PROVIDER_CLASS);
            existingProvider.getOrCreateAndroidAttribute("authorities", ATTR_AUTHORITIES).setValueAsString(authority);
            existingProvider.getOrCreateAndroidAttribute("exported", ATTR_EXPORTED).setValueAsBoolean(false);
            existingProvider.getOrCreateAndroidAttribute("multiprocess", ATTR_MULTIPROCESS).setValueAsBoolean(true);
            existingProvider.getOrCreateAndroidAttribute("initOrder", ATTR_INIT_ORDER).setTypeAndData(ValueType.DEC, Integer.MAX_VALUE);
        }

        // Store original certificate in provider meta-data (update if already present)
        ResXmlElement meta = null;
        for (Iterator<ResXmlElement> it = existingProvider.getElements(); it.hasNext(); ) {
            ResXmlElement child = it.next();
            if ("meta-data".equals(child.getName())) {
                ResXmlAttribute nameAttr = child.searchAttributeByResourceId(ATTR_NAME);
                if (nameAttr != null && META_ORIG_SIG.equals(nameAttr.getValueAsString())) {
                    meta = child;
                    break;
                }
            }
        }
        if (meta == null) {
            meta = existingProvider.newElement("meta-data");
            meta.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(META_ORIG_SIG);
        }
        meta.getOrCreateAndroidAttribute("value", ATTR_VALUE).setValueAsString(certB64);

        ResXmlElement redirectMeta = null;
        for (Iterator<ResXmlElement> it = existingProvider.getElements(); it.hasNext(); ) {
            ResXmlElement child = it.next();
            if ("meta-data".equals(child.getName())) {
                ResXmlAttribute nameAttr = child.searchAttributeByResourceId(ATTR_NAME);
                if (nameAttr != null && META_ORIG_APK_REDIRECT.equals(nameAttr.getValueAsString())) {
                    redirectMeta = child;
                    break;
                }
            }
        }
        if (redirectMeta == null) {
            redirectMeta = existingProvider.newElement("meta-data");
            redirectMeta.getOrCreateAndroidAttribute("name", ATTR_NAME).setValueAsString(META_ORIG_APK_REDIRECT);
        }
        redirectMeta.getOrCreateAndroidAttribute("value", ATTR_VALUE).setValueAsBoolean(enhancedOrigApk);

        manifest.refresh();
        manifest.writeBytes(out);
        return out;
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
