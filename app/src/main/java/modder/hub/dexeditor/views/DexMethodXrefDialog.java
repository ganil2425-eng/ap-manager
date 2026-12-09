package modder.hub.dexeditor.views;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;

import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.apmanager.app.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import io.github.abdurazaaqmohammed.util.misc.AppExecutors;
import io.github.codehasan.colorpicker.extensions.Extensions;
import modder.hub.dexeditor.activity.DexEditorActivity;

/**
 * Interactive Ghidra/JADX-style Cross-Reference (Xref) Inspector for DEX methods:
 * shows Incoming Callers ("Who calls this?"), Outgoing Callees ("What does it call?"),
 * Field Xrefs, and Const Strings inside the method with 1-tap navigation.
 */
public final class DexMethodXrefDialog {

    private static final class XrefEntry {
        final String display;
        final String jumpClassKey;
        final String jumpMethod;

        XrefEntry(String display, String jumpClassKey, String jumpMethod) {
            this.display = display;
            this.jumpClassKey = jumpClassKey;
            this.jumpMethod = jumpMethod;
        }
    }

    private DexMethodXrefDialog() {}

    public static void showForClassOrCursor(DexEditorActivity activity, String classKey, String cursorToken) {
        if (activity == null || activity.classTree == null || activity.classTree.classMap == null || classKey == null) {
            return;
        }
        ClassDef curDef = activity.classTree.classMap.get(classKey);
        if (curDef == null) {
            Extensions.showMessage(activity, "Class definition not loaded.");
            return;
        }
        List<Method> allMethods = new ArrayList<>();
        for (Method m : curDef.getMethods()) {
            allMethods.add(m);
        }
        if (allMethods.isEmpty()) {
            Extensions.showMessage(activity, "No methods found in class.");
            return;
        }

        if (cursorToken != null && !cursorToken.isEmpty()) {
            List<Method> matched = new ArrayList<>();
            for (Method m : allMethods) {
                if (cursorToken.equals(m.getName())) matched.add(m);
            }
            if (matched.size() == 1) {
                inspectMethod(activity, curDef, matched.get(0));
                return;
            }
            if (matched.size() > 1) {
                promptMethodChoice(activity, curDef, matched);
                return;
            }
        }
        promptMethodChoice(activity, curDef, allMethods);
    }

    private static void promptMethodChoice(DexEditorActivity activity, ClassDef owner, List<Method> methods) {
        String[] labels = new String[methods.size()];
        for (int i = 0; i < methods.size(); i++) {
            Method m = methods.get(i);
            labels[i] = m.getName() + buildProto(m);
        }
        new MaterialAlertDialogBuilder(activity)
                .setTitle("Select Method for Xrefs (" + shortName(owner.getType()) + ")")
                .setItems(labels, (d, which) -> inspectMethod(activity, owner, methods.get(which)))
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    public static void inspectMethod(DexEditorActivity activity, ClassDef owner, Method target) {
        String targetDesc = owner.getType(); // Lpkg/Cls;
        String targetName = target.getName();
        String targetProto = buildProto(target);

        AlertCircularProgress pd = new AlertCircularProgress(activity);
        pd.setMessage("Indexing callers & callees...");
        pd.show();

        AppExecutors.io().execute(() -> {
            List<XrefEntry> incoming = new ArrayList<>();
            List<XrefEntry> outgoing = new ArrayList<>();
            Set<String> fieldRefs = new LinkedHashSet<>();
            Set<String> strings = new LinkedHashSet<>();

            // 1. Outgoing callees, field refs, strings from target method itself
            MethodImplementation selfImpl = target.getImplementation();
            Set<String> seenOut = new LinkedHashSet<>();
            if (selfImpl != null) {
                for (Instruction inst : selfImpl.getInstructions()) {
                    if (!(inst instanceof ReferenceInstruction ri)) continue;
                    Object ref = ri.getReference();
                    if (ref instanceof MethodReference mr) {
                        String key = toClassKey(mr.getDefiningClass());
                        String sig = key.replace('/', '.') + "." + mr.getName() + buildMethodRefProto(mr);
                        if (seenOut.add(sig) && outgoing.size() < 120) {
                            outgoing.add(new XrefEntry("[OUT] " + sig, key, mr.getName()));
                        }
                    } else if (ref instanceof FieldReference fr && fieldRefs.size() < 60) {
                        fieldRefs.add(toClassKey(fr.getDefiningClass()).replace('/', '.')
                                + "." + fr.getName() + ":" + fr.getType());
                    } else if (ref instanceof StringReference sr && strings.size() < 60) {
                        String val = sr.getString();
                        if (val != null && !val.isEmpty()) {
                            strings.add(val.length() > 96 ? val.substring(0, 93) + "..." : val);
                        }
                    }
                }
            }

            // 2. Incoming callers across all loaded classes
            List<ClassDef> snapshot = activity.classTree != null && activity.classTree.classMap != null
                    ? new ArrayList<>(activity.classTree.classMap.values())
                    : new ArrayList<>();
            for (ClassDef cd : snapshot) {
                if (incoming.size() >= 150) break;
                String callerKey = toClassKey(cd.getType());
                for (Method cm : cd.getMethods()) {
                    MethodImplementation impl = cm.getImplementation();
                    if (impl == null) continue;
                    boolean callsTarget = false;
                    for (Instruction inst : impl.getInstructions()) {
                        if (inst instanceof ReferenceInstruction ri && ri.getReference() instanceof MethodReference mr) {
                            if (targetName.equals(mr.getName())
                                    && targetDesc.equals(mr.getDefiningClass())
                                    && targetProto.equals(buildMethodRefProto(mr))) {
                                callsTarget = true;
                                break;
                            }
                        }
                    }
                    if (callsTarget) {
                        String label = "[IN]  " + callerKey.replace('/', '.') + "." + cm.getName() + buildProto(cm);
                        incoming.add(new XrefEntry(label, callerKey, cm.getName()));
                        if (incoming.size() >= 150) break;
                    }
                }
            }

            List<XrefEntry> combined = new ArrayList<>();
            combined.addAll(incoming);
            combined.addAll(outgoing);
            for (String f : fieldRefs) combined.add(new XrefEntry("[FLD] " + f, null, null));
            for (String s : strings) combined.add(new XrefEntry("[STR] \"" + s + "\"", null, null));

            String headerSummary = toClassKey(targetDesc).replace('/', '.') + "." + targetName + targetProto
                    + "\nIncoming Callers: " + incoming.size()
                    + "  |  Outgoing Calls: " + outgoing.size()
                    + "  |  Fields: " + fieldRefs.size()
                    + "  |  Strings: " + strings.size();

            AppExecutors.runOnUiIfAlive(activity, () -> {
                try { pd.dismiss(); } catch (Exception ignored) {}
                showXrefResultsDialog(activity, headerSummary, combined);
            });
        });
    }

    private static void showXrefResultsDialog(DexEditorActivity activity, String headerSummary, List<XrefEntry> allEntries) {
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        TextView statsTv = new TextView(activity);
        statsTv.setText(headerSummary);
        statsTv.setTextSize(12f);
        statsTv.setPadding(0, 0, 0, Math.round(6 * d));
        root.addView(statsTv);

        EditText filterEt = new EditText(activity);
        filterEt.setHint("Filter [IN], [OUT], [FLD], [STR], class/method...");
        filterEt.setSingleLine(true);
        root.addView(filterEt);

        ListView listView = new ListView(activity);
        List<XrefEntry> shown = new ArrayList<>(allEntries);
        List<String> shownLabels = new ArrayList<>(allEntries.size());
        for (XrefEntry e : allEntries) shownLabels.add(e.display);
        ArrayAdapter<String> adapter = new ArrayAdapter<>(activity, android.R.layout.simple_list_item_1, shownLabels);
        listView.setAdapter(adapter);
        root.addView(listView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.round(360 * d)));

        filterEt.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override
            public void afterTextChanged(Editable s) {
                String q = s != null ? s.toString().trim().toLowerCase(Locale.ROOT) : "";
                shown.clear();
                shownLabels.clear();
                for (XrefEntry e : allEntries) {
                    if (q.isEmpty() || e.display.toLowerCase(Locale.ROOT).contains(q)) {
                        shown.add(e);
                        shownLabels.add(e.display);
                    }
                }
                adapter.notifyDataSetChanged();
            }
        });

        MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(activity)
                .setTitle("Method Cross-References (Xrefs)")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .setNeutralButton(android.R.string.copy, (dlg, w) -> {
                    StringBuilder sb = new StringBuilder(headerSummary).append('\n');
                    for (XrefEntry e : allEntries) sb.append(e.display).append('\n');
                    ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("DEX Xrefs", sb.toString()));
                        Extensions.showMessage(activity, R.string.copied);
                    }
                });
        androidx.appcompat.app.AlertDialog dlg = builder.show();

        listView.setOnItemClickListener((parent, view, pos, id) -> {
            if (pos < 0 || pos >= shown.size()) return;
            XrefEntry chosen = shown.get(pos);
            if (chosen.jumpClassKey != null && activity.classTree != null
                    && activity.classTree.classMap != null
                    && activity.classTree.classMap.containsKey(chosen.jumpClassKey)) {
                dlg.dismiss();
                activity.openClassWithMethod(chosen.jumpClassKey, chosen.jumpMethod);
            } else {
                ClipboardManager cm = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("Xref Item", chosen.display));
                    Extensions.showMessage(activity, R.string.copied);
                }
            }
        });
    }

    private static String toClassKey(String dexDesc) {
        if (dexDesc == null) return "";
        if (dexDesc.startsWith("L") && dexDesc.endsWith(";")) {
            return dexDesc.substring(1, dexDesc.length() - 1);
        }
        return dexDesc;
    }

    private static String shortName(String dexDesc) {
        String k = toClassKey(dexDesc);
        int sl = k.lastIndexOf('/');
        return sl >= 0 ? k.substring(sl + 1) : k;
    }

    private static String buildProto(Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (MethodParameter p : m.getParameters()) sb.append(p.getType());
        sb.append(')').append(m.getReturnType());
        return sb.toString();
    }

    private static String buildMethodRefProto(MethodReference mr) {
        StringBuilder sb = new StringBuilder("(");
        for (CharSequence p : mr.getParameterTypes()) sb.append(p);
        sb.append(')').append(mr.getReturnType());
        return sb.toString();
    }
}
