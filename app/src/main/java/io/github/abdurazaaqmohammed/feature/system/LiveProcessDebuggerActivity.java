package io.github.abdurazaaqmohammed.feature.system;

import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.tabs.TabLayout;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.apmanager.app.R;
import io.github.abdurazaaqmohammed.feature.apk.PatchAuditLog;
import io.github.abdurazaaqmohammed.privilege.api.PrivilegeManager;
import io.github.abdurazaaqmohammed.privilege.api.ShellSession;
import io.github.abdurazaaqmohammed.ui.common.base.BaseActivity;
import io.github.abdurazaaqmohammed.ui.common.util.UiButtons;
import io.github.abdurazaaqmohammed.ui.UiFields;
import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.abdurazaaqmohammed.util.text.ShellQuote;
import io.github.codehasan.colorpicker.extensions.Extensions;

/**
 * x64dbg-style Live Android Process Debugger, Memory Map / Hex Inspector & Patcher.
 *
 * <p>Supports three privilege tiers cleanly:
 * <ul>
 *   <li><b>Root</b>: Full {@code /proc/<pid>/maps}, {@code /proc/<pid>/mem} read &amp; byte-patch,
 *       and {@code frida-inject} live breakpoints/hooks.</li>
 *   <li><b>Shizuku (Non-Root ADB Shell)</b>: Live process enumeration, {@code dumpsys}, PID {@code logcat},
 *       and full {@code run-as &lt;pkg&gt;} memory-map inspection for debuggable APKs.</li>
 *   <li><b>Non-Root Gadget</b>: Launches {@link FridaConsoleActivity} or generates live Frida JS
 *       breakpoints/memory patches targeting injected Frida Gadget ({@code 127.0.0.1:27042}).</li>
 * </ul>
 */
public class LiveProcessDebuggerActivity extends BaseActivity {

    public static final String EXTRA_PACKAGE_NAME = "package_name";

    private static final Pattern MAPS_PATTERN = Pattern.compile(
            "^([0-9a-fA-F]+)-([0-9a-fA-F]+)\\s+(\\S+)\\s+([0-9a-fA-F]+)\\s+\\S+\\s+\\S+(?:\\s+(.*))?$");

    private static final class ProcEntry {
        final String pid;
        final String user;
        final String name;
        final boolean debuggable;

        ProcEntry(String pid, String user, String name, boolean debuggable) {
            this.pid = pid;
            this.user = user;
            this.name = name;
            this.debuggable = debuggable;
        }

        @Override
        public String toString() {
            return String.format(Locale.US, "[PID %s] %s  (%s%s)",
                    pid, name, user, debuggable ? " â€¢ DEBUGGABLE" : "");
        }
    }

    private static final class MapRegion {
        final String startHex;
        final String endHex;
        final String perms;
        final String offsetHex;
        final String path;
        final long sizeBytes;

        MapRegion(String startHex, String endHex, String perms, String offsetHex, String path, long sizeBytes) {
            this.startHex = startHex;
            this.endHex = endHex;
            this.perms = perms;
            this.offsetHex = offsetHex;
            this.path = path;
            this.sizeBytes = sizeBytes;
        }

        @Override
        public String toString() {
            String module = path.isEmpty() ? "[anon]" : path;
            return String.format(Locale.US, "0x%s-0x%s  %-4s  %8s  %s",
                    startHex, endHex, perms, formatBytes(sizeBytes), module);
        }
    }

    private TextView statusBanner;
    private TabLayout tabs;
    private LinearLayout paneProcesses;
    private LinearLayout paneMaps;
    private LinearLayout paneHex;
    private LinearLayout paneHooks;
    private LinearLayout paneConsole;

    private final List<ProcEntry> allProcs = new ArrayList<>();
    private final List<ProcEntry> filteredProcs = new ArrayList<>();
    private ArrayAdapter<ProcEntry> procAdapter;

    private final List<MapRegion> allRegions = new ArrayList<>();
    private final List<MapRegion> filteredRegions = new ArrayList<>();
    private ArrayAdapter<MapRegion> regionAdapter;

    private TextInputEditText addrInput;
    private TextInputEditText sizeInput;
    private TextInputEditText patchHexInput;
    private TextView hexOutput;
    private TextView consoleView;
    private ScrollView consoleScroll;

    private String attachedPid = "";
    private String attachedPkg = "";
    private boolean attachedDebuggable = false;
    private volatile Process logcatProc;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        int pad = dp(12);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        MaterialToolbar toolbar = new MaterialToolbar(this);
        toolbar.setTitle("Live Debugger & Patcher (x64dbg Mode)");
        toolbar.setNavigationIcon(R.drawable.ic_back);
        toolbar.setNavigationOnClickListener(v -> finish());
        root.addView(toolbar);

        statusBanner = new TextView(this);
        statusBanner.setPadding(pad, dp(4), pad, dp(6));
        statusBanner.setTextSize(12f);
        statusBanner.setTypeface(Typeface.MONOSPACE);
        root.addView(statusBanner);

        tabs = new TabLayout(this);
        tabs.setTabMode(TabLayout.MODE_SCROLLABLE);
        tabs.addTab(tabs.newTab().setText("Processes"));
        tabs.addTab(tabs.newTab().setText("Memory Map"));
        tabs.addTab(tabs.newTab().setText("Hex / Patch"));
        tabs.addTab(tabs.newTab().setText("Breakpoints / Hooks"));
        tabs.addTab(tabs.newTab().setText("Console / Logcat"));
        root.addView(tabs);

        paneProcesses = buildProcessesPane(pad);
        paneMaps = buildMapsPane(pad);
        paneHex = buildHexPane(pad);
        paneHooks = buildHooksPane(pad);
        paneConsole = buildConsolePane(pad);

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        container.addView(paneProcesses, matchParentParams());
        container.addView(paneMaps, matchParentParams());
        container.addView(paneHex, matchParentParams());
        container.addView(paneHooks, matchParentParams());
        container.addView(paneConsole, matchParentParams());
        root.addView(container);

        setContentView(root);
        selectTab(0);
        tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override public void onTabSelected(TabLayout.Tab tab) { selectTab(tab.getPosition()); }
            @Override public void onTabUnselected(TabLayout.Tab tab) {}
            @Override public void onTabReselected(TabLayout.Tab tab) {}
        });

        String extraPkg = getIntent().getStringExtra(EXTRA_PACKAGE_NAME);
        if (!TextUtils.isEmpty(extraPkg)) {
            attachedPkg = extraPkg.trim();
        }
        refreshCapabilitiesAndProcesses();
    }

    @Override
    protected void onDestroy() {
        stopLiveLogcat();
        super.onDestroy();
    }

    private LinearLayout.LayoutParams matchParentParams() {
        return new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
    }

    private void selectTab(int index) {
        paneProcesses.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        paneMaps.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        paneHex.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        paneHooks.setVisibility(index == 3 ? View.VISIBLE : View.GONE);
        paneConsole.setVisibility(index == 4 ? View.VISIBLE : View.GONE);
    }

    private LinearLayout buildProcessesPane(int pad) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(pad, dp(6), pad, pad);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnRefresh = UiButtons.create(this, android.R.string.ok, UiButtons.Variant.TONAL);
        btnRefresh.setText("Refresh PIDs");
        btnRefresh.setOnClickListener(v -> refreshCapabilitiesAndProcesses());
        MaterialButton btnFrida = UiButtons.create(this, R.string.frida_console, UiButtons.Variant.OUTLINED);
        btnFrida.setOnClickListener(v -> openFridaConsole());
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.setMarginEnd(dp(6));
        btnRow.addView(btnRefresh, lp1);
        btnRow.addView(btnFrida, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ll.addView(btnRow);

        TextInputLayout filterBox = UiFields.box(this, "Filter running process / package...");
        TextInputEditText filterEt = new TextInputEditText(filterBox.getContext());
        filterEt.setSingleLine(true);
        filterBox.addView(filterEt);
        ll.addView(filterBox);

        ListView lv = new ListView(this);
        procAdapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, filteredProcs);
        lv.setAdapter(procAdapter);
        lv.setOnItemClickListener((p, v, pos, id) -> attachToProcess(filteredProcs.get(pos)));
        ll.addView(lv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        filterEt.addTextChangedListener(new SimpleAfterWatcher(s -> filterProcs(s)));
        return ll;
    }

    private LinearLayout buildMapsPane(int pad) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(pad, dp(6), pad, pad);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnReload = UiButtons.create(this, android.R.string.ok, UiButtons.Variant.TONAL);
        btnReload.setText("Reload Maps");
        btnReload.setOnClickListener(v -> loadMemoryMaps());
        MaterialButton btnNativeOnly = UiButtons.create(this, android.R.string.ok, UiButtons.Variant.OUTLINED);
        btnNativeOnly.setText(".so / .dex Only");
        btnNativeOnly.setOnClickListener(v -> filterMaps(".so|.dex|.oat|.vdex"));
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.setMarginEnd(dp(6));
        row.addView(btnReload, lp1);
        row.addView(btnNativeOnly, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ll.addView(row);

        TextInputLayout filterBox = UiFields.box(this, "Filter module (e.g. libil2cpp.so, libflutter.so, r-xp)");
        TextInputEditText filterEt = new TextInputEditText(filterBox.getContext());
        filterEt.setSingleLine(true);
        filterBox.addView(filterEt);
        ll.addView(filterBox);

        ListView lv = new ListView(this);
        regionAdapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, filteredRegions);
        lv.setAdapter(regionAdapter);
        lv.setOnItemClickListener((p, v, pos, id) -> {
            MapRegion reg = filteredRegions.get(pos);
            addrInput.setText("0x" + reg.startHex);
            tabs.selectTab(tabs.getTabAt(2));
            readMemoryHex();
        });
        ll.addView(lv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        filterEt.addTextChangedListener(new SimpleAfterWatcher(this::filterMaps));
        return ll;
    }

    private LinearLayout buildHexPane(int pad) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(pad, dp(6), pad, pad);

        LinearLayout inputs = new LinearLayout(this);
        inputs.setOrientation(LinearLayout.HORIZONTAL);
        TextInputLayout addrBox = UiFields.box(this, "Address (hex, e.g. 0x71004000)");
        addrInput = new TextInputEditText(addrBox.getContext());
        addrInput.setSingleLine(true);
        addrBox.addView(addrInput);
        LinearLayout.LayoutParams lpAddr = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.5f);
        lpAddr.setMarginEnd(dp(6));
        inputs.addView(addrBox, lpAddr);

        TextInputLayout sizeBox = UiFields.box(this, "Bytes");
        sizeInput = new TextInputEditText(sizeBox.getContext());
        sizeInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        sizeInput.setText("256");
        sizeBox.addView(sizeInput);
        inputs.addView(sizeBox, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.7f));
        ll.addView(inputs);

        TextInputLayout patchBox = UiFields.box(this, "Write Hex Bytes (e.g. 20 00 80 D2 C0 03 5F D6)");
        patchHexInput = new TextInputEditText(patchBox.getContext());
        patchHexInput.setSingleLine(true);
        patchBox.addView(patchHexInput);
        ll.addView(patchBox);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnRead = UiButtons.create(this, R.string.apply, UiButtons.Variant.PRIMARY);
        btnRead.setText("Read Mem");
        btnRead.setOnClickListener(v -> readMemoryHex());
        MaterialButton btnSearch = UiButtons.create(this, R.string.search, UiButtons.Variant.OUTLINED);
        btnSearch.setText("Dump Strings");
        btnSearch.setOnClickListener(v -> dumpRegionStrings());
        MaterialButton btnPatch = UiButtons.create(this, R.string.apply, UiButtons.Variant.TONAL);
        btnPatch.setText("Write Patch");
        btnPatch.setOnClickListener(v -> confirmAndWriteMemoryPatch());

        LinearLayout.LayoutParams bLp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        bLp1.setMarginEnd(dp(4));
        LinearLayout.LayoutParams bLp2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        bLp2.setMarginEnd(dp(4));
        btnRow.addView(btnRead, bLp1);
        btnRow.addView(btnSearch, bLp2);
        btnRow.addView(btnPatch, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ll.addView(btnRow);

        ScrollView sv = new ScrollView(this);
        HorizontalScrollView hsv = new HorizontalScrollView(this);
        hexOutput = new TextView(this);
        hexOutput.setTypeface(Typeface.MONOSPACE);
        hexOutput.setTextSize(11.5f);
        hexOutput.setTextIsSelectable(true);
        hexOutput.setPadding(0, dp(8), 0, dp(8));
        hexOutput.setText("Select a process and memory map region (or enter address) to inspect live memory.");
        hsv.addView(hexOutput);
        sv.addView(hsv);
        ll.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return ll;
    }

    private LinearLayout buildHooksPane(int pad) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(pad, dp(6), pad, pad);

        TextView hint = new TextView(this);
        hint.setText("Create live Frida / x64dbg runtime breakpoints, register traces (x0..x7), return-value overrides, or live .so memory patches:");
        hint.setTextSize(12.5f);
        ll.addView(hint);

        TextInputLayout moduleBox = UiFields.box(this, "Module (.so) or Java Class (e.g. libil2cpp.so or com.app.Auth)");
        TextInputEditText moduleEt = new TextInputEditText(moduleBox.getContext());
        moduleEt.setSingleLine(true);
        moduleBox.addView(moduleEt);
        ll.addView(moduleBox);

        TextInputLayout targetBox = UiFields.box(this, "Offset (hex, e.g. 0x1A2B4) or Java Method Name");
        TextInputEditText targetEt = new TextInputEditText(targetBox.getContext());
        targetEt.setSingleLine(true);
        targetBox.addView(targetEt);
        ll.addView(targetBox);

        TextInputLayout payloadBox = UiFields.box(this, "ARM64 Patch Hex (e.g. 20 00 80 D2 C0 03 5F D6) or JS return");
        TextInputEditText payloadEt = new TextInputEditText(payloadBox.getContext());
        payloadEt.setSingleLine(true);
        payloadBox.addView(payloadEt);
        ll.addView(payloadBox);

        MaterialButton btnNativeBp = UiButtons.create(this, R.string.apply, UiButtons.Variant.TONAL);
        btnNativeBp.setText("Generate Native ARM64 Breakpoint & Register Logger");
        MaterialButton btnNativePatch = UiButtons.create(this, R.string.apply, UiButtons.Variant.PRIMARY);
        btnNativePatch.setText("Generate Live Memory Byte-Patch Script");
        MaterialButton btnJavaHook = UiButtons.create(this, R.string.apply, UiButtons.Variant.OUTLINED);
        btnJavaHook.setText("Generate Java Method Trace / Override Hook");

        MaterialButton btnFlagObserver = UiButtons.create(this, R.string.apply, UiButtons.Variant.TONAL);
        btnFlagObserver.setText("Generate Live Activity & Flag Observer (Read-Only)");

        ll.addView(btnNativeBp);
        ll.addView(btnNativePatch);
        ll.addView(btnJavaHook);
        ll.addView(btnFlagObserver);

        EditText scriptPreview = new EditText(this);
        scriptPreview.setTypeface(Typeface.MONOSPACE);
        scriptPreview.setTextSize(11.5f);
        scriptPreview.setGravity(Gravity.TOP | Gravity.START);
        scriptPreview.setMinLines(8);
        ll.addView(scriptPreview, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        btnNativeBp.setOnClickListener(v -> {
            String mod = textOf(moduleEt, "libil2cpp.so").replace("'", "\\'");
            String off = textOf(targetEt, "0x0").replace("'", "");
            scriptPreview.setText(
                    "var base = Module.findBaseAddress('" + mod + "');\n"
                    + "if (base) {\n"
                    + "  var target = base.add(ptr('" + off + "'));\n"
                    + "  console.log('[x64dbg-BP] Attached at ' + target);\n"
                    + "  Interceptor.attach(target, {\n"
                    + "    onEnter: function(args) {\n"
                    + "      var c = this.context;\n"
                    + "      console.log('[HIT] pc=' + c.pc + ' lr=' + c.lr + ' x0=' + c.x0 + ' x1=' + c.x1 + ' x2=' + c.x2);\n"
                    + "    },\n"
                    + "    onLeave: function(retval) {\n"
                    + "      console.log('[RET] retval=' + retval);\n"
                    + "    }\n"
                    + "  });\n"
                    + "} else { console.log('Module not loaded: " + mod + "'); }\n");
        });

        btnNativePatch.setOnClickListener(v -> {
            String mod = textOf(moduleEt, "libil2cpp.so").replace("'", "\\'");
            String off = textOf(targetEt, "0x0").replace("'", "");
            String hex = textOf(payloadEt, "20 00 80 D2 C0 03 5F D6").trim();
            byte[] bytes = parseHexBytes(hex);
            StringBuilder arr = new StringBuilder("[");
            for (int i = 0; i < bytes.length; i++) {
                if (i > 0) arr.append(',');
                arr.append("0x").append(String.format(Locale.US, "%02X", bytes[i] & 0xFF));
            }
            arr.append("]");
            scriptPreview.setText(
                    "var base = Module.findBaseAddress('" + mod + "');\n"
                    + "if (base) {\n"
                    + "  var addr = base.add(ptr('" + off + "'));\n"
                    + "  var patch = " + arr + ";\n"
                    + "  Memory.protect(addr, patch.length, 'rwx');\n"
                    + "  Memory.writeByteArray(addr, patch);\n"
                    + "  console.log('[x64dbg-PATCH] Patched ' + patch.length + ' bytes at ' + addr);\n"
                    + "} else { console.log('Module not loaded: " + mod + "'); }\n");
        });

        btnJavaHook.setOnClickListener(v -> {
            String cls = textOf(moduleEt, "com.example.App").replace("'", "\\'");
            String method = textOf(targetEt, "isPremium").replace("'", "\\'");
            String retExpr = textOf(payloadEt, "true");
            scriptPreview.setText(
                    "Java.perform(function() {\n"
                    + "  var C = Java.use('" + cls + "');\n"
                    + "  var ov = C['" + method + "'].overloads;\n"
                    + "  for (var i = 0; i < ov.length; i++) {\n"
                    + "    ov[i].implementation = function() {\n"
                    + "      console.log('[JAVA-BP] " + cls + "." + method + " args=' + JSON.stringify([].slice.call(arguments)));\n"
                    + "      return " + retExpr + ";\n"
                    + "    };\n"
                    + "  }\n"
                    + "  console.log('[JAVA-BP] Hooked ' + ov.length + ' overload(s)');\n"
                    + "});\n");
        });

        btnFlagObserver.setOnClickListener(v -> scriptPreview.setText(
                "// Read-only observer: reveals which Activity and config/pref flags control each screen\n"
                + "Java.perform(function() {\n"
                + "  var Act = Java.use('android.app.Activity');\n"
                + "  Act.onResume.implementation = function() {\n"
                + "    console.log('[ACTIVITY] ' + this.getClass().getName());\n"
                + "    return this.onResume();\n"
                + "  };\n"
                + "  try {\n"
                + "    var Sp = Java.use('android.app.SharedPreferencesImpl');\n"
                + "    Sp.getBoolean.overload('java.lang.String', 'boolean').implementation = function(k, defVal) {\n"
                + "      var res = this.getBoolean(k, defVal);\n"
                + "      console.log('[FLAG-BOOL] ' + k + ' = ' + res + ' (default ' + defVal + ')');\n"
                + "      return res;\n"
                + "    };\n"
                + "  } catch (e) { console.log('[FLAG-BOOL] skip: ' + e); }\n"
                + "  var Int = Java.use('android.content.Intent');\n"
                + "  Int.getBooleanExtra.overload('java.lang.String', 'boolean').implementation = function(k, defVal) {\n"
                + "    var res = this.getBooleanExtra(k, defVal);\n"
                + "    console.log('[INTENT-FLAG] ' + k + ' = ' + res);\n"
                + "    return res;\n"
                + "  };\n"
                + "});\n"));

        MaterialButton btnRunFrida = UiButtons.create(this, R.string.apply, UiButtons.Variant.PRIMARY);
        btnRunFrida.setText("Save Hook & Open Frida Live Injector");
        btnRunFrida.setOnClickListener(v -> {
            String js = scriptPreview.getText() == null ? "" : scriptPreview.getText().toString();
            if (js.trim().isEmpty()) {
                Extensions.showMessage(this, "Generate or type a hook script first");
                return;
            }
            try {
                File out = new File(getCacheDir(), "live_debugger_hook.js");
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    fos.write(js.getBytes(StandardCharsets.UTF_8));
                }
                PatchAuditLog.record(this, attachedPkg.isEmpty() ? "live_process" : attachedPkg,
                        "Live Hook Script", "Generated live breakpoint/patch script", js);
                openFridaConsole();
            } catch (Exception e) {
                Extensions.showMessage(this, "Save failed: " + e.getMessage());
            }
        });
        ll.addView(btnRunFrida);
        return ll;
    }

    private LinearLayout buildConsolePane(int pad) {
        LinearLayout ll = new LinearLayout(this);
        ll.setOrientation(LinearLayout.VERTICAL);
        ll.setPadding(pad, dp(6), pad, pad);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        MaterialButton btnLogcat = UiButtons.create(this, R.string.apply, UiButtons.Variant.TONAL);
        btnLogcat.setText("Stream PID Logcat");
        btnLogcat.setOnClickListener(v -> toggleLiveLogcat());
        MaterialButton btnDumpsys = UiButtons.create(this, R.string.apply, UiButtons.Variant.OUTLINED);
        btnDumpsys.setText("Inspect Process Info");
        btnDumpsys.setOnClickListener(v -> inspectProcessDumpsys());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMarginEnd(dp(6));
        row.addView(btnLogcat, lp);
        row.addView(btnDumpsys, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        ll.addView(row);

        MaterialButton btnTraceFlags = UiButtons.create(this, R.string.apply, UiButtons.Variant.TONAL);
        btnTraceFlags.setText("Trace Foreground Activity & Prefs (Running Side-by-Side)");
        btnTraceFlags.setOnClickListener(v -> traceLiveActivityAndFlags());
        LinearLayout.LayoutParams traceLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        traceLp.topMargin = dp(4);
        ll.addView(btnTraceFlags, traceLp);

        consoleScroll = new ScrollView(this);
        consoleView = new TextView(this);
        consoleView.setTypeface(Typeface.MONOSPACE);
        consoleView.setTextSize(11.5f);
        consoleView.setTextIsSelectable(true);
        consoleView.setPadding(0, dp(8), 0, dp(8));
        consoleScroll.addView(consoleView);
        ll.addView(consoleScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return ll;
    }

    private void refreshCapabilitiesAndProcesses() {
        AppExecutors.io().execute(() -> {
            boolean root = PrivilegeManager.Root.isRootAvailable(this);
            boolean shizuku = PrivilegeManager.Shizuku.ready() || PrivilegeManager.shizuku().isGranted();
            String mode = root ? "ROOT (Full /proc/pid/mem + Frida)"
                    : (shizuku ? "SHIZUKU (Non-Root Shell + run-as debuggable)"
                    : "NON-ROOT (Frida Gadget / Exported UI)");
            String banner = "Mode: " + mode + (attachedPid.isEmpty() ? "" : " | Attached PID " + attachedPid + " (" + attachedPkg + ")");

            List<ProcEntry> list = new ArrayList<>();
            PackageManager pm = getPackageManager();
            String raw = execPrivileged(root, shizuku, "ps -A -o PID,USER,NAME 2>/dev/null || ps");
            if (raw != null) {
                for (String line : raw.split("\n")) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("PID") || trimmed.startsWith("USER")) continue;
                    String[] parts = trimmed.split("\\s+");
                    if (parts.length < 2) continue;
                    String pid = parts[0].matches("\\d+") ? parts[0] : (parts.length > 1 && parts[1].matches("\\d+") ? parts[1] : "");
                    if (pid.isEmpty()) continue;
                    String name = parts[parts.length - 1];
                    String user = parts[0].equals(pid) ? parts[1] : parts[0];
                    if (name.contains(".") || !user.equals("root")) {
                        boolean dbg = isPackageDebuggable(pm, name);
                        list.add(new ProcEntry(pid, user, name, dbg));
                    }
                }
            }
            if (list.isEmpty()) {
                // Standard non-root fallback without Shizuku: list installed user/debuggable apps
                // so users can target them via Frida Gadget (127.0.0.1:27042) or dumps.
                try {
                    for (ApplicationInfo ai : pm.getInstalledApplications(0)) {
                        boolean isSys = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                        boolean dbg = (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
                        if (!isSys || dbg) {
                            list.add(new ProcEntry("non-root", dbg ? "debuggable" : "user-app", ai.packageName, dbg));
                        }
                    }
                } catch (Throwable ignored) {}
            }
            AppExecutors.runOnUiIfAlive(this, () -> {
                statusBanner.setText(banner);
                allProcs.clear();
                allProcs.addAll(list);
                filterProcs("");
                if (!attachedPkg.isEmpty() && attachedPid.isEmpty()) {
                    for (ProcEntry e : list) {
                        if (attachedPkg.equals(e.name)) {
                            attachToProcess(e);
                            break;
                        }
                    }
                }
            });
        });
    }

    private void attachToProcess(ProcEntry proc) {
        attachedPid = proc.pid;
        attachedPkg = proc.name;
        attachedDebuggable = proc.debuggable;
        appendConsole("Attached to PID " + attachedPid + " (" + attachedPkg + ", debuggable=" + attachedDebuggable + ")\n");
        statusBanner.setText("Attached: PID " + attachedPid + " | " + attachedPkg);
        loadMemoryMaps();
        tabs.selectTab(tabs.getTabAt(1));
    }

    private void loadMemoryMaps() {
        if (attachedPid.isEmpty()) {
            Extensions.showMessage(this, "Attach to a running process first");
            return;
        }
        if (!attachedPid.matches("\\d+")) {
            appendConsole("Process '" + attachedPkg + "' loaded in non-privileged mode (no numeric PID). Use Frida Gadget / Breakpoints & Hooks tab, or start Shizuku for live PID maps.\n");
            return;
        }
        AppExecutors.io().execute(() -> {
            boolean root = PrivilegeManager.Root.isRootAvailable(this);
            boolean shizuku = PrivilegeManager.Shizuku.ready() || PrivilegeManager.shizuku().isGranted();
            String cmd;
            if (root) {
                cmd = "cat /proc/" + attachedPid + "/maps";
            } else if (shizuku && attachedDebuggable && !attachedPkg.isEmpty()) {
                cmd = "run-as " + ShellQuote.escapeShellArg(attachedPkg) + " cat /proc/" + attachedPid + "/maps";
            } else {
                AppExecutors.runOnUiIfAlive(this, () ->
                        appendConsole("Memory map blocked by Android SELinux: requires Root OR Shizuku with a DEBUGGABLE APK (use Cross-Version/Debug Patcher first).\n"));
                return;
            }
            String out = execPrivileged(root, shizuku, cmd);
            List<MapRegion> regions = new ArrayList<>();
            if (out != null) {
                for (String line : out.split("\n")) {
                    Matcher m = MAPS_PATTERN.matcher(line.trim());
                    if (!m.find()) continue;
                    String sHex = m.group(1);
                    String eHex = m.group(2);
                    long sz = 0;
                    try {
                        BigInteger s = new BigInteger(sHex, 16);
                        BigInteger e = new BigInteger(eHex, 16);
                        sz = e.subtract(s).longValue();
                    } catch (Exception ignored) {}
                    String path = m.group(5) == null ? "" : m.group(5).trim();
                    regions.add(new MapRegion(sHex, eHex, m.group(3), m.group(4), path, sz));
                }
            }
            AppExecutors.runOnUiIfAlive(this, () -> {
                allRegions.clear();
                allRegions.addAll(regions);
                filterMaps("");
                appendConsole("Loaded " + regions.size() + " memory regions for PID " + attachedPid + "\n");
            });
        });
    }

    private void readMemoryHex() {
        if (attachedPid.isEmpty()) {
            Extensions.showMessage(this, "Attach to a running process first");
            return;
        }
        String addrStr = textOf(addrInput, "").replaceFirst("^0[xX]", "").trim();
        if (addrStr.isEmpty()) return;
        int count = 256;
        try {
            count = Math.max(16, Math.min(8192, Integer.parseInt(textOf(sizeInput, "256"))));
        } catch (NumberFormatException ignored) {}

        final int byteCount = count;
        AppExecutors.io().execute(() -> {
            try {
                BigInteger addr = new BigInteger(addrStr, 16);
                byte[] mem = readProcMemBytes(addr, byteCount);
                String formatted = formatHexDump(addr, mem);
                AppExecutors.runOnUiIfAlive(this, () -> hexOutput.setText(formatted));
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(this, () ->
                        hexOutput.setText("Memory read failed: " + e.getMessage()
                                + "\n\nTip: Root is required to read /proc/<pid>/mem directly (or use Frida Console for non-root Gadget hooks)."));
            }
        });
    }

    private void dumpRegionStrings() {
        if (attachedPid.isEmpty()) return;
        String addrStr = textOf(addrInput, "").replaceFirst("^0[xX]", "").trim();
        if (addrStr.isEmpty()) return;
        AppExecutors.io().execute(() -> {
            try {
                BigInteger addr = new BigInteger(addrStr, 16);
                byte[] mem = readProcMemBytes(addr, 4096);
                StringBuilder strings = new StringBuilder("=== ASCII Strings (4KB window from 0x" + addrStr + ") ===\n");
                StringBuilder cur = new StringBuilder();
                for (int i = 0; i < mem.length; i++) {
                    int b = mem[i] & 0xFF;
                    if (b >= 32 && b < 127) {
                        cur.append((char) b);
                    } else {
                        if (cur.length() >= 4) {
                            strings.append("0x").append(addr.add(BigInteger.valueOf(i - cur.length())).toString(16))
                                    .append(": ").append(cur).append('\n');
                        }
                        cur.setLength(0);
                    }
                }
                AppExecutors.runOnUiIfAlive(this, () -> hexOutput.setText(strings.toString()));
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(this, () -> hexOutput.setText("String scan failed: " + e.getMessage()));
            }
        });
    }

    private void confirmAndWriteMemoryPatch() {
        if (attachedPid.isEmpty()) return;
        if (!PrivilegeManager.Root.isRootAvailable(this)) {
            Extensions.showMessage(this, "Direct /proc/pid/mem write requires Root; use Hooks tab for Frida Gadget patching.");
            return;
        }
        String addrStr = textOf(addrInput, "").replaceFirst("^0[xX]", "").trim();
        String hexStr = textOf(patchHexInput, "").trim();
        byte[] bytes = parseHexBytes(hexStr);
        if (addrStr.isEmpty() || bytes.length == 0) {
            Extensions.showMessage(this, "Enter valid hex address and bytes");
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle("Confirm Live Memory Write")
                .setMessage("Write " + bytes.length + " bytes at 0x" + addrStr + " in PID " + attachedPid + "?")
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.apply, (d, w) -> AppExecutors.io().execute(() -> {
                    try {
                        BigInteger addr = new BigInteger(addrStr, 16);
                        File tmp = new File(getCacheDir(), "live_patch.bin");
                        try (FileOutputStream fos = new FileOutputStream(tmp)) {
                            fos.write(bytes);
                        }
                        String cmd = "dd if=" + ShellQuote.escapeShellArg(tmp.getAbsolutePath())
                                + " of=/proc/" + attachedPid + "/mem bs=1 seek=" + addr.toString() + " conv=notrunc 2>&1";
                        ShellSession.ShellResult res = PrivilegeManager.Root.execute(this, cmd, 15);
                        tmp.delete();
                        PatchAuditLog.record(this, attachedPkg, "Live Memory Patch",
                                "Wrote " + bytes.length + "B @ 0x" + addrStr, hexStr);
                        AppExecutors.runOnUiIfAlive(this, () -> {
                            appendConsole("[MEM-PATCH] " + res.output() + " " + res.error() + "\n");
                            readMemoryHex();
                        });
                    } catch (Exception e) {
                        AppExecutors.runOnUiIfAlive(this, () -> appendConsole("[MEM-PATCH ERR] " + e.getMessage() + "\n"));
                    }
                }))
                .show();
    }

    private byte[] readProcMemBytes(BigInteger addr, int count) throws Exception {
        boolean hasRoot = PrivilegeManager.Root.isRootAvailable(this);
        boolean hasShizuku = PrivilegeManager.Shizuku.ready() || PrivilegeManager.shizuku().isGranted();
        String body = "dd if=/proc/" + attachedPid + "/mem bs=1 skip=" + addr.toString() + " count=" + count + " 2>/dev/null";
        Process p;
        if (hasRoot) {
            String su = PrivilegeManager.Root.suBinary(this);
            p = new ProcessBuilder(su == null || su.isEmpty() ? "su" : su, "-c", body).start();
        } else if (hasShizuku && attachedDebuggable && !attachedPkg.isEmpty() && attachedPid.matches("\\d+")) {
            p = PrivilegeManager.shizuku().startProcess("run-as " + ShellQuote.escapeShellArg(attachedPkg) + " " + body);
            if (p == null) throw new IllegalStateException("Shizuku process start failed");
        } else {
            throw new IllegalStateException("Requires Root OR Shizuku + Debuggable APK (patch app with Debuggable first)");
        }
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (InputStream is = p.getInputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        }
        p.waitFor();
        byte[] out = bos.toByteArray();
        if (out.length == 0) {
            throw new IllegalStateException("0 bytes returned (page may be unmapped or unreadable)");
        }
        return out;
    }

    private void inspectProcessDumpsys() {
        if (attachedPkg.isEmpty()) {
            Extensions.showMessage(this, "Attach to a process first");
            return;
        }
        AppExecutors.io().execute(() -> {
            boolean root = PrivilegeManager.Root.isRootAvailable(this);
            boolean shizuku = PrivilegeManager.Shizuku.ready() || PrivilegeManager.shizuku().isGranted();
            String raw = execPrivileged(root, shizuku, "dumpsys activity activities 2>/dev/null");
            String res = filterDumpsysLines(raw, attachedPkg, 60);
            AppExecutors.runOnUiIfAlive(this, () ->
                    appendConsole("=== Process Inspection (" + attachedPkg + ") ===\n" + (raw == null ? "(no privilege)" : res) + "\n"));
        });
    }

    private void traceLiveActivityAndFlags() {
        AppExecutors.io().execute(() -> {
            boolean root = PrivilegeManager.Root.isRootAvailable(this);
            boolean shizuku = PrivilegeManager.Shizuku.ready() || PrivilegeManager.shizuku().isGranted();
            StringBuilder sb = new StringBuilder();
            String rawTop = execPrivileged(root, shizuku, "dumpsys activity top 2>/dev/null");
            String top = filterDumpsysLines(rawTop, "ACTIVITY|Task|mResumed|Added|Looper", 40);
            sb.append("=== Live Top Activity & Controllers ===\n");
            sb.append(top.isEmpty()
                    ? "(Requires Shizuku or Root to query dumpsys activity top)\n"
                    : top).append('\n');

            if (!attachedPkg.isEmpty()) {
                String prefsCmd = root
                        ? "ls /data/data/" + ShellQuote.escapeShellArg(attachedPkg) + "/shared_prefs 2>/dev/null"
                        : (shizuku && attachedDebuggable
                        ? "run-as " + ShellQuote.escapeShellArg(attachedPkg) + " ls shared_prefs 2>/dev/null"
                        : null);
                if (prefsCmd != null) {
                    String files = execPrivileged(root, shizuku, prefsCmd);
                    if (files != null && !files.trim().isEmpty()) {
                        sb.append("\n=== SharedPreferences Flag Stores (").append(attachedPkg).append(") ===\n")
                                .append(files.trim()).append('\n');
                    }
                }
            }
            String out = sb.toString();
            AppExecutors.runOnUiIfAlive(this, () -> appendConsole(out + "\n"));
        });
    }

    private static String filterDumpsysLines(String raw, String keywordsOrPipe, int maxLines) {
        if (raw == null || raw.isEmpty()) return "";
        String[] needles = keywordsOrPipe.toLowerCase(Locale.ROOT).split("\\|");
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (String line : raw.split("\n")) {
            String lower = line.toLowerCase(Locale.ROOT);
            boolean match = lower.contains("hist") || lower.contains("resumed");
            if (!match) {
                for (String n : needles) {
                    if (!n.isEmpty() && lower.contains(n)) {
                        match = true;
                        break;
                    }
                }
            }
            if (match) {
                sb.append(line).append('\n');
                if (++count >= maxLines) break;
            }
        }
        return sb.toString().trim();
    }

    private void toggleLiveLogcat() {
        if (logcatProc != null) {
            stopLiveLogcat();
            appendConsole("[Logcat stopped]\n");
            return;
        }
        if (attachedPid.isEmpty()) {
            Extensions.showMessage(this, "Attach to a process first");
            return;
        }
        if (!attachedPid.matches("\\d+")) {
            appendConsole("[Logcat requires active numeric PID via Shizuku or Root]\n");
            return;
        }
        AppExecutors.io().execute(() -> {
            try {
                boolean root = PrivilegeManager.Root.isRootAvailable(this);
                Process p;
                String cmd = "logcat --pid=" + attachedPid + " -v brief";
                if (root) {
                    String su = PrivilegeManager.Root.suBinary(this);
                    p = new ProcessBuilder(su == null || su.isEmpty() ? "su" : su, "-c", cmd).redirectErrorStream(true).start();
                } else {
                    p = PrivilegeManager.shizuku().startProcess(cmd);
                }
                if (p == null) {
                    AppExecutors.runOnUiIfAlive(this, () -> appendConsole("[Logcat stream requires Root or Shizuku]\n"));
                    return;
                }
                logcatProc = p;
                AppExecutors.runOnUiIfAlive(this, () -> appendConsole("[Streaming logcat for PID " + attachedPid + "]\n"));
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    int count = 0;
                    while ((line = br.readLine()) != null && logcatProc == p && count++ < 500) {
                        final String l = line;
                        AppExecutors.runOnUiIfAlive(this, () -> appendConsole(l + "\n"));
                    }
                }
            } catch (Exception e) {
                AppExecutors.runOnUiIfAlive(this, () -> appendConsole("[Logcat err] " + e.getMessage() + "\n"));
            } finally {
                stopLiveLogcat();
            }
        });
    }

    @Override
    protected void onDestroy() {
        stopLiveLogcat();
        super.onDestroy();
    }

    private void stopLiveLogcat() {
        Process p = logcatProc;
        logcatProc = null;
        if (p != null) {
            try { p.destroy(); } catch (Exception ignored) {}
        }
    }

    private String execPrivileged(boolean root, boolean shizuku, String cmd) {
        if (root) {
            ShellSession.ShellResult r = PrivilegeManager.Root.execute(this, cmd, 15);
            return r.output();
        }
        if (shizuku) {
            ShellSession.Result r = PrivilegeManager.shizuku().exec(cmd, 15);
            return r.stdout;
        }
        return null;
    }

    private void openFridaConsole() {
        Intent intent = new Intent(this, FridaConsoleActivity.class);
        if (!attachedPkg.isEmpty()) intent.putExtra(FridaConsoleActivity.EXTRA_PACKAGE_NAME, attachedPkg);
        startActivity(intent);
    }

    private void filterProcs(String query) {
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        filteredProcs.clear();
        for (ProcEntry e : allProcs) {
            if (q.isEmpty() || e.name.toLowerCase(Locale.ROOT).contains(q) || e.pid.contains(q)) {
                filteredProcs.add(e);
            }
        }
        if (procAdapter != null) procAdapter.notifyDataSetChanged();
    }

    private void filterMaps(String query) {
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        filteredRegions.clear();
        if (q.isEmpty()) {
            filteredRegions.addAll(allRegions);
        } else {
            String[] orParts = q.split("\\|");
            for (MapRegion r : allRegions) {
                String haystack = (r.path + " " + r.perms + " " + r.startHex).toLowerCase(Locale.ROOT);
                for (String token : orParts) {
                    if (!token.isEmpty() && haystack.contains(token)) {
                        filteredRegions.add(r);
                        break;
                    }
                }
            }
        }
        if (regionAdapter != null) regionAdapter.notifyDataSetChanged();
    }

    private void appendConsole(String msg) {
        if (consoleView == null) return;
        consoleView.append(msg);
        if (consoleScroll != null) consoleScroll.post(() -> consoleScroll.fullScroll(View.FOCUS_DOWN));
    }

    private static boolean isPackageDebuggable(PackageManager pm, String pkg) {
        try {
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            return (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static String formatHexDump(BigInteger base, byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i += 16) {
            sb.append(String.format(Locale.US, "0x%12s | ", base.add(BigInteger.valueOf(i)).toString(16)));
            StringBuilder ascii = new StringBuilder();
            for (int j = 0; j < 16; j++) {
                if (i + j < data.length) {
                    int b = data[i + j] & 0xFF;
                    sb.append(String.format(Locale.US, "%02X ", b));
                    ascii.append(b >= 32 && b < 127 ? (char) b : '.');
                } else {
                    sb.append("   ");
                }
            }
            sb.append("| ").append(ascii).append('\n');
        }
        return sb.toString();
    }

    private static byte[] parseHexBytes(String hex) {
        String clean = hex == null ? "" : hex.replaceAll("[^0-9a-fA-F]", "");
        int len = clean.length() / 2;
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + "B";
        if (bytes < 1024 * 1024) return (bytes / 1024) + "KB";
        return String.format(Locale.US, "%.1fMB", bytes / (1024.0 * 1024.0));
    }

    private static String textOf(EditText et, String fallback) {
        if (et == null || et.getText() == null) return fallback;
        String s = et.getText().toString().trim();
        return s.isEmpty() ? fallback : s;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private static final class SimpleAfterWatcher implements TextWatcher {
        private final java.util.function.Consumer<String> cb;
        SimpleAfterWatcher(java.util.function.Consumer<String> cb) { this.cb = cb; }
        @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
        @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
        @Override public void afterTextChanged(Editable s) { cb.accept(s == null ? "" : s.toString()); }
    }
}
