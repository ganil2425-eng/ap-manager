package io.github.ap_manager.feature.apk;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.preference.PreferenceManager;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.apmanager.app.R;
import io.github.ap_manager.plugins.ext.ApkMoreAction;
import io.github.ap_manager.plugins.ext.ExtensionRegistry;
import io.github.ap_manager.plugins.ipc.ExternalActions;

public final class ApkMoreMenuOrder {

    public static final String SIGN = "sign";
    public static final String OPT = "opt";
    public static final String AAPT2_OPT = "aapt2_opt";
    public static final String DECOMPILE = "decompile";
    public static final String JADX_JAVA = "jadx_java";
    public static final String REFACTOR = "refactor";
    public static final String PROTECT = "protect";
    public static final String CLONE = "clone";
    public static final String ADD_TOAST = "add_toast";
    public static final String REMOVE_TOASTS = "remove_toasts";
    public static final String KILL_ADS = "kill_ads";
    public static final String REMOVE_TELEMETRY = "remove_telemetry";
    public static final String ENCRYPT_STRINGS = "encrypt_strings";
    public static final String REMOVE_SIG = "remove_sig";
    public static final String KILL_SIG = "kill_sig";
    public static final String SIG_HEALTH = "sig_health";
    public static final String SECURITY_SCAN = "security_scan";
    public static final String QUICK_EDIT = "quick_edit";
    public static final String MANIFEST_TOGGLES = "manifest_toggles";
    public static final String DEBUG_MITM = "debug_mitm";
    public static final String PERMISSIONS = "permissions";
    public static final String COMPONENTS = "components";
    public static final String XPOSED_PATCH = "npatch";
    public static final String MULTIPLEX = "multiplex";
    public static final String IL2CPP = "il2cpp";
    public static final String PATCH_LIBS = "patch_libs";
    public static final String FLUTTER = "flutter";
    public static final String FRIDA = "frida";
    public static final String JIAGU = "jiagu";
    public static final String PAIRIP_SPLIT = "pairip_split";
    public static final String SPLIT_APK = "split_apk";
    public static final String PATCH_ADVISOR = "patch_advisor";
    public static final String OFFLINE_AI = "offline_ai";
    public static final String APK_FLOW = "apk_flow";
    public static final String PERF_FIXER = "perf_fixer";
    public static final String PROTECTION_REMOVER = "protection_remover";
    public static final String PATCH_AUDIT = "patch_audit";
    public static final String DUMP_HUB = "dump_hub";
    public static final String ENGINE_DUMPER = "engine_dumper";
    public static final String LIVE_PATCH = "live_patch";
    public static final String COMPAT_PATCH = "compat_patch";
    public static final String INTENT_TESTER = "intent_tester";
    public static final String SDK_CONTROL_MAP = "sdk_control_map";
    public static final String APK_BLOAT_CHECK = "apk_bloat_check";
    public static final String APK_DIFF = "apk_diff";

    public static final String[] DEFAULT_ORDER = {
            SIGN, OPT, AAPT2_OPT, DECOMPILE, JADX_JAVA, REFACTOR, PROTECT, CLONE,
            PATCH_ADVISOR, OFFLINE_AI, ENGINE_DUMPER, APK_FLOW, SDK_CONTROL_MAP, APK_BLOAT_CHECK, APK_DIFF, PERF_FIXER, PROTECTION_REMOVER, PATCH_AUDIT, DUMP_HUB, LIVE_PATCH, COMPAT_PATCH,
            ADD_TOAST, REMOVE_TOASTS, KILL_ADS, REMOVE_TELEMETRY, ENCRYPT_STRINGS, KILL_SIG, REMOVE_SIG, SIG_HEALTH, SECURITY_SCAN,
            QUICK_EDIT, MANIFEST_TOGGLES, DEBUG_MITM, PERMISSIONS, COMPONENTS, INTENT_TESTER, XPOSED_PATCH, MULTIPLEX,
            IL2CPP, PATCH_LIBS, FLUTTER, FRIDA, JIAGU, PAIRIP_SPLIT, SPLIT_APK
    };

    public record MenuItem(String id, String label) {}

    private ApkMoreMenuOrder() {}

    public static List<String> load(Context context) {
        List<String> order = new ArrayList<>();
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
            String saved = prefs.getString("apk_more_menu_order", "");
            if (saved != null && !saved.isEmpty()) {
                for (String id : saved.split(",")) {
                    id = id.trim();
                    if (!id.isEmpty() && !order.contains(id)) order.add(id);
                }
            }
        } catch (Exception ignored) {}

        for (String id : DEFAULT_ORDER) {
            if (!order.contains(id)) order.add(id);
        }

        try {
            for (ApkMoreAction ext : ExtensionRegistry.apkActions()) {
                if (ext != null) {
                    String id = ext.id();
                    if (id != null && !order.contains(id)) order.add(id);
                }
            }
        } catch (Exception ignored) {}

        try {
            for (ExternalActions.Entry e : ExternalActions.apkEntries(context)) {
                if (e != null && e.id != null && !order.contains(e.id)) order.add(e.id);
            }
        } catch (Exception ignored) {}

        return order;
    }

    public static void save(Context context, List<String> order) {
        if (order == null) return;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < order.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(order.get(i));
        }
        PreferenceManager.getDefaultSharedPreferences(context).edit()
                .putString("apk_more_menu_order", sb.toString()).apply();
    }

    public static Set<String> getHiddenIds(Context context) {
        try {
            Set<String> set = PreferenceManager.getDefaultSharedPreferences(context)
                    .getStringSet("apk_more_menu_hidden_ids", null);
            if (set != null) return new HashSet<>(set);
        } catch (Exception ignored) {}
        return new HashSet<>();
    }

    public static void setHiddenIds(Context context, Set<String> hiddenIds) {
        try {
            PreferenceManager.getDefaultSharedPreferences(context).edit()
                    .putStringSet("apk_more_menu_hidden_ids", hiddenIds == null ? new HashSet<>() : hiddenIds)
                    .apply();
        } catch (Exception ignored) {}
    }

    public static String labelFor(Context context, String id) {
        if (id == null) return "";
        switch (id) {
            case SIGN: return context.getString(R.string.sign_apk);
            case OPT: return context.getString(R.string.optimize_apk);
            case AAPT2_OPT: return context.getString(R.string.aapt2_optimize);
            case DECOMPILE: return context.getString(R.string.decompile_reandroid_apkeditor);
            case JADX_JAVA: return context.getString(R.string.decompile_to_java_jadx);
            case REFACTOR: return context.getString(R.string.refactor_obfuscated_resource_names);
            case PROTECT: return context.getString(R.string.protect_reandroid_apkeditor);
            case CLONE: return context.getString(R.string.clone_apk);
            case ADD_TOAST: return context.getString(R.string.add_toast_dialog);
            case REMOVE_TOASTS: return context.getString(R.string.remove_all_toasts);
            case KILL_ADS: return context.getString(R.string.kill_ads_dialogs);
            case REMOVE_TELEMETRY: return context.getString(R.string.remove_telemetry);
            case ENCRYPT_STRINGS: return context.getString(R.string.encrypt_dex_strings);
            case REMOVE_SIG: return context.getString(R.string.remove_signature);
            case KILL_SIG: return context.getString(R.string.kill_signature_verification);
            case SIG_HEALTH: return context.getString(R.string.signature_health);
            case SECURITY_SCAN: return context.getString(R.string.security_scan_title);
            case QUICK_EDIT: return context.getString(R.string.quick_edit);
            case MANIFEST_TOGGLES: return context.getString(R.string.manifest_toggles);
            case DEBUG_MITM: return context.getString(R.string.debug_mitm_patch);
            case PERMISSIONS: return context.getString(R.string.permissions);
            case COMPONENTS: return context.getString(R.string.component_blocker);
            case XPOSED_PATCH: return context.getString(R.string.npatch_integrated);
            case MULTIPLEX: return context.getString(R.string.multiplex_apk);
            case IL2CPP: return context.getString(R.string.il2cpp_dump_native);
            case PATCH_LIBS: return context.getString(R.string.patch_native_libs);
            case FLUTTER: return context.getString(R.string.flutter_tools);
            case FRIDA: return context.getString(R.string.frida_gadget);
            case JIAGU: return context.getString(R.string.jiagu_unpack);
            case PAIRIP_SPLIT: return context.getString(R.string.pairip_split_remove);
            case SPLIT_APK: return "APK -> APKS / APKM / XAPK";
            case PATCH_ADVISOR: return "Smart Patch Suggestions";
            case OFFLINE_AI: return "Offline AI APK Analyzer";
            case APK_FLOW: return "APK Flow & Controller Map";
            case PERF_FIXER: return "Performance & Stability Fixer";
            case PROTECTION_REMOVER: return "Protection Remover (All-in-One)";
            case PATCH_AUDIT: return "Patch Audit Log";
            case DUMP_HUB: return "Dump Hub (APK / DEX / Memory)";
            case ENGINE_DUMPER: return "Multi-Engine Dumper (1-Click)";
            case LIVE_PATCH: return "Live Patch Running APK";
            case COMPAT_PATCH: return "Cross-Version Compat Patch (Old <-> New Android)";
            case INTENT_TESTER: return context.getString(R.string.intent_deeplink_tester);
            case SDK_CONTROL_MAP: return "SDK & Protection Call-Site Map";
            case APK_BLOAT_CHECK: return "APK Bloat & 16KB ELF Audit";
            case APK_DIFF: return "APK v1 vs v2 Diff Compare";
            default: {
                for (ApkMoreAction ext : ExtensionRegistry.apkActions()) {
                    if (ext != null && id.equals(ext.id())) {
                        return ext.title() == null || ext.title().isEmpty() ? ext.id() : ext.title();
                    }
                }
                for (ExternalActions.Entry e : ExternalActions.apkEntries(context)) {
                    if (e != null && id.equals(e.id)) {
                        return e.title == null || e.title.isEmpty() ? e.id : e.title;
                    }
                }
                return id;
            }
        }
    }

    public static int iconFor(String id) {
        if (id == null) return R.drawable.baseline_info_24;
        switch (id) {
            case SIGN: return R.drawable.baseline_check_circle_24;
            case OPT: return R.drawable.gavel_24px;
            case AAPT2_OPT: return R.drawable.gavel_24px;
            case DECOMPILE: return R.drawable.code_24px;
            case JADX_JAVA: return R.drawable.code_24px;
            case REFACTOR: return R.drawable.baseline_drive_file_rename_outline_24;
            case PROTECT: return R.drawable.lock_24px;
            case CLONE: return R.drawable.control_point_duplicate_24px;
            case ADD_TOAST: return R.drawable.add_24px;
            case REMOVE_TOASTS: return R.drawable.baseline_remove_circle_24;
            case KILL_ADS: return R.drawable.baseline_remove_circle_24;
            case REMOVE_TELEMETRY: return R.drawable.ic_shield_24;
            case ENCRYPT_STRINGS: return R.drawable.lock_24px;
            case REMOVE_SIG: return R.drawable.lock_open_24px;
            case KILL_SIG: return R.drawable.ic_shield_24;
            case SIG_HEALTH: return R.drawable.baseline_info_24;
            case SECURITY_SCAN: return R.drawable.ic_shield_24;
            case QUICK_EDIT: return R.drawable.edit_24px;
            case MANIFEST_TOGGLES: return R.drawable.baseline_settings_24;
            case DEBUG_MITM: return R.drawable.code_24px;
            case PERMISSIONS: return R.drawable.baseline_info_24;
            case COMPONENTS: return R.drawable.baseline_settings_24;
            case XPOSED_PATCH: return R.drawable.tools_24px;
            case MULTIPLEX: return R.drawable.stacks_24px;
            case IL2CPP: return R.drawable.terminal_24px;
            case PATCH_LIBS: return R.drawable.tools_24px;
            case FLUTTER: return R.drawable.tools_24px;
            case FRIDA: return R.drawable.terminal_24px;
            case JIAGU: return R.drawable.terminal_24px;
            case PAIRIP_SPLIT: return R.drawable.ic_shield_24;
            case SPLIT_APK: return R.drawable.stacks_24px;
            case PATCH_ADVISOR: return R.drawable.ic_shield_24;
            case OFFLINE_AI: return R.drawable.code_24px;
            case APK_FLOW: return R.drawable.code_24px;
            case PERF_FIXER: return R.drawable.gavel_24px;
            case PROTECTION_REMOVER: return R.drawable.ic_shield_24;
            case PATCH_AUDIT: return R.drawable.baseline_info_24;
            case DUMP_HUB: return R.drawable.terminal_24px;
            case ENGINE_DUMPER: return R.drawable.terminal_24px;
            case LIVE_PATCH: return R.drawable.terminal_24px;
            case COMPAT_PATCH: return R.drawable.tools_24px;
            case INTENT_TESTER: return R.drawable.tools_24px;
            case SDK_CONTROL_MAP: return R.drawable.ic_shield_24;
            case APK_BLOAT_CHECK: return R.drawable.baseline_info_24;
            case APK_DIFF: return R.drawable.baseline_compare_24;
            default: return R.drawable.baseline_info_24;
        }
    }

    /** MT-Pro category badge color for each APK option. */
    public static int colorFor(String id) {
        if (id == null) return 0xFF42A5F5;
        switch (id) {
            case SIGN:
            case OPT:
            case AAPT2_OPT:
            case PROTECT:
            case PERF_FIXER:
            case COMPAT_PATCH:
                return 0xFF43A047; // Emerald: Sign, Optimize, Compatibility
            case DECOMPILE:
            case JADX_JAVA:
            case REFACTOR:
            case APK_FLOW:
            case QUICK_EDIT:
                return 0xFF1E88E5; // Electric Blue: Decompile, Flow, Edit
            case PATCH_ADVISOR:
            case OFFLINE_AI:
            case SECURITY_SCAN:
            case SIG_HEALTH:
            case PATCH_AUDIT:
            case SDK_CONTROL_MAP:
            case APK_BLOAT_CHECK:
            case APK_DIFF:
                return 0xFF00ACC1; // Cyan: AI Advisor, Security Scan, Audit
            case PROTECTION_REMOVER:
            case PAIRIP_SPLIT:
            case KILL_SIG:
            case REMOVE_SIG:
            case KILL_ADS:
            case REMOVE_TELEMETRY:
            case REMOVE_TOASTS:
                return 0xFFE53935; // Vivid Red: Protection & Cleanup
            case DUMP_HUB:
            case ENGINE_DUMPER:
            case LIVE_PATCH:
            case FRIDA:
            case IL2CPP:
            case PATCH_LIBS:
            case FLUTTER:
            case JIAGU:
            case XPOSED_PATCH:
            case DEBUG_MITM:
                return 0xFF8E24AA; // Purple: Native, Frida, Live Debug, Dump
            case SPLIT_APK:
            case MULTIPLEX:
            case CLONE:
            case PERMISSIONS:
            case COMPONENTS:
            case MANIFEST_TOGGLES:
            case INTENT_TESTER:
            case ADD_TOAST:
            case ENCRYPT_STRINGS:
            default:
                return 0xFFFB8C00; // Amber: Bundles, Manifest, Intents
        }
    }
}
