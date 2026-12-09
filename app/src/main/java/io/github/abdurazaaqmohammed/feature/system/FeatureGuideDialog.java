package io.github.abdurazaaqmohammed.feature.system;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.MaterialColors;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import io.github.abdurazaaqmohammed.ui.common.util.DialogUtil;
import io.github.abdurazaaqmohammed.ui.main.MainActivity;

/**
 * Interactive In-App Feature Guide & Visual Workflow Chart explaining every
 * major AP Manager capability, how it works step-by-step, and patch safety rules.
 */
public final class FeatureGuideDialog {

    private record GuideSection(String title, String category, String flowChart, String details) {}

    private FeatureGuideDialog() {}

    public static void show(MainActivity activity, DialogUtil dialogUtil) {
        if (activity == null) return;
        float d = activity.getResources().getDisplayMetrics().density;
        int pad = Math.round(14 * d);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Math.round(8 * d), pad, Math.round(8 * d));

        EditText searchBox = new EditText(activity);
        searchBox.setHint("Filter features (e.g. PairIP, Java, Shizuku, Flow, Compat)...");
        searchBox.setSingleLine(true);
        root.addView(searchBox);

        ScrollView scroll = new ScrollView(activity);
        LinearLayout cardsContainer = new LinearLayout(activity);
        cardsContainer.setOrientation(LinearLayout.VERTICAL);
        cardsContainer.setPadding(0, Math.round(8 * d), 0, Math.round(8 * d));
        scroll.addView(cardsContainer);

        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                Math.round(440 * d)));

        List<GuideSection> sections = buildSections();
        renderCards(activity, cardsContainer, sections, "", d);

        searchBox.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override
            public void afterTextChanged(Editable s) {
                renderCards(activity, cardsContainer, sections, s != null ? s.toString().trim() : "", d);
            }
        });

        dialogUtil.styleAlertDialog(dialogUtil.getDialogBuilder()
                .setTitle("AP Manager Feature Guide & Flow Chart")
                .setView(root)
                .setPositiveButton(android.R.string.ok, null)
                .show());
    }

    private static void renderCards(Context context, LinearLayout container,
                                    List<GuideSection> sections, String query, float d) {
        container.removeAllViews();
        String q = query.toLowerCase(Locale.ROOT);
        int surface = MaterialColors.getColor(context, com.google.android.material.R.attr.colorSurfaceContainer, Color.DKGRAY);
        int outline = MaterialColors.getColor(context, com.google.android.material.R.attr.colorOutlineVariant, Color.GRAY);
        int primary = MaterialColors.getColor(context, android.R.attr.colorPrimary, 0xFF00ADB5);
        int onSurface = MaterialColors.getColor(context, com.google.android.material.R.attr.colorOnSurface, Color.WHITE);

        int count = 0;
        for (GuideSection s : sections) {
            if (!q.isEmpty()) {
                String haystack = (s.title + " " + s.category + " " + s.flowChart + " " + s.details).toLowerCase(Locale.ROOT);
                if (!haystack.contains(q)) continue;
            }
            count++;

            MaterialCardView card = new MaterialCardView(context);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.bottomMargin = Math.round(10 * d);
            card.setLayoutParams(lp);
            card.setRadius(12 * d);
            card.setStrokeWidth(Math.max(1, Math.round(d)));
            card.setStrokeColor(outline);
            card.setCardBackgroundColor(surface);
            card.setCardElevation(0);

            LinearLayout body = new LinearLayout(context);
            body.setOrientation(LinearLayout.VERTICAL);
            int cp = Math.round(12 * d);
            body.setPadding(cp, cp, cp, cp);

            TextView badgeTv = new TextView(context);
            badgeTv.setText(s.category.toUpperCase(Locale.ROOT));
            badgeTv.setTextSize(10);
            badgeTv.setTypeface(Typeface.DEFAULT_BOLD);
            badgeTv.setTextColor(primary);
            body.addView(badgeTv);

            TextView titleTv = new TextView(context);
            titleTv.setText(s.title);
            titleTv.setTextSize(15);
            titleTv.setTypeface(Typeface.DEFAULT_BOLD);
            titleTv.setTextColor(onSurface);
            titleTv.setPadding(0, Math.round(2 * d), 0, Math.round(6 * d));
            body.addView(titleTv);

            TextView flowTv = new TextView(context);
            flowTv.setText(s.flowChart);
            flowTv.setTextSize(11);
            flowTv.setTypeface(Typeface.MONOSPACE);
            flowTv.setTextColor(primary);
            flowTv.setPadding(Math.round(8 * d), Math.round(6 * d), Math.round(8 * d), Math.round(6 * d));
            body.addView(flowTv);

            TextView detailsTv = new TextView(context);
            detailsTv.setText(s.details);
            detailsTv.setTextSize(12);
            detailsTv.setTextColor(onSurface);
            detailsTv.setPadding(0, Math.round(6 * d), 0, 0);
            body.addView(detailsTv);

            card.addView(body);
            container.addView(card);
        }

        if (count == 0) {
            TextView empty = new TextView(context);
            empty.setText("No matching feature guide entries for \"" + query + "\".");
            empty.setPadding(Math.round(8 * d), Math.round(16 * d), Math.round(8 * d), Math.round(16 * d));
            empty.setVisibility(View.VISIBLE);
            container.addView(empty);
        }
    }

    private static List<GuideSection> buildSections() {
        List<GuideSection> list = new ArrayList<>();

        list.add(new GuideSection(
                "1. Protection Remover (All-in-One) & Smart Advisor",
                "APK Security & Anti-Tamper",
                "[Scan APK] -> [Detect PairIP / Root / Frida / Debug / Ads / Telemetry]\n"
                        + "    -> [Chain Clean Passes] -> [Inject SigKill + Orig-APK Hook] -> [Sign]",
                "Kya karta hai:\n"
                        + "- PairIP/Split metadata, root/Frida/Xposed/debug boolean checks, trackers, aur ad SDK calls ko scan karke safe tarike se strip karta hai.\n"
                        + "- Button-Safe Guard: Listener/Callback lene wale methods (e.g. RewardedAd / Dialog listeners) ko skip karta hai taaki app ke buttons freeze na hon.\n"
                        + "- Hardware Play Integrity & server-side auth untouched rehte hain."
        ));

        list.add(new GuideSection(
                "2. Editable Java Mode, Smali & Smart Patch Guide",
                "DEX Reverse Engineering IDE",
                "[classes.dex] -> [JADX / Fallback Java View] -> [Edit Code / Smali]\n"
                        + "    -> [Smart Patch Advisor: Where to Patch / Where NOT to Patch]\n"
                        + "    -> [Register Analyzer] -> [Compile DEX] -> [Auto-Sign]",
                "Kaise kaam karta hai:\n"
                        + "- Java tab ab directly editable hai: return booleans/constants/strings change karke Save dabane par JavaPatchBridge seedha DEX opcode update karta hai.\n"
                        + "- Find Usages: Editor me cursor word ya Smali reference par Find Usages dabayen — cross-DEX method, field, aur string usages turant milenge.\n"
                        + "- Control-Flow Graph: Chhote methods ke liye offline Viz.js diagram aur bade methods ke liye Low-RAM safe Flow Blocks (crash-proof)."
        ));

        list.add(new GuideSection(
                "3. AI Studio (Online Multi-API + Offline RE Engine)",
                "Online + Offline AI",
                "[DEX / Class / Method] -> [AI Overview: Offline Tab or Online API Tab]\n"
                        + "    |-- Offline: 0ms Logic Explain + Flag Scan + ARM64 Hex + Crash Fix\n"
                        + "    |-- Online: Gemini 2.5 / OpenAI / Groq / OpenRouter / DeepSeek + Q&A Bar",
                "Kaise use karein:\n"
                        + "- Online AI ke liye Settings me API Key paste karein (`AIza...` Gemini ke liye, ya `sk-`/`gsk_`/`sk-or-` OpenAI/Groq/OpenRouter ke liye) aur neeche Ask AI bar me apna sawal likhein.\n"
                        + "- Bina internet ke Offline tab aur Offline AI Studio dialog instant Smali/Java logic, config/preference flags, register usage, aur crash-cause samjhate hain."
        ));

        list.add(new GuideSection(
                "4. APKS / APKM / XAPK <-> APK Converter + Splitter",
                "App Bundles & Split Merging",
                "[.apks/.apkm/.xapk] -> [ArchiveFile / Zip4j Extract] -> [Merge + Fallback]\n"
                        + "    -> [Strip Vending Splits + Inject SigKill] -> [ZipAlign + Re-Sign .apk]",
                "Kya karta hai:\n"
                        + "- Split bundles ko single installable APK me merge karta hai aur saare Play Split metadata tags clean karta hai (duplicate-entry fallback + Zip4j safety ke saath).\n"
                        + "- Reverse mode (APK Splitter) kisi universal APK ko ABI / DPI / Language ke hisaab se lightweight .apks/.apkm/.xapk me tod sakta hai."
        ));

        list.add(new GuideSection(
                "5. Cross-Version Compatibility Patcher (Old <-> New Android)",
                "Device Compatibility",
                "[Inspect minSdk / targetSdk / Splits / Native Libs]\n"
                        + "    |-- New App on Old Phone -> Lower minSdk + extractNativeLibs=true + Strip Splits\n"
                        + "    |-- Old App on Android 13-16 -> Bump targetSdk + Add exported + 16KB Align",
                "Kab use karein:\n"
                        + "- Naye apps ko Android 10 (jaise Redmi Note 7 Pro) par chalane ya purane apps ko latest Android par crash hone se bachane ke liye.\n"
                        + "- DEX high-API risk report bhi dikhata hai agar app kuch naye framework APIs call karta hai."
        ));

        list.add(new GuideSection(
                "6. Permission Control & Virtual Location Guard",
                "Privacy Sandbox",
                "[Manifest Permissions + DEX Location/ID Calls]\n"
                        + "    -> [Disable Permission OR Redirect to PrivGuardHook]\n"
                        + "    -> [App Keeps Running With Safe Virtual Coords / Empty ID]",
                "Fayda:\n"
                        + "- Agar app bina Location permission ke open nahi hota, to Location access band karke safe virtual coordinates return kara sakte hain taaki app crash na ho."
        ));

        list.add(new GuideSection(
                "7. Live Process Debugger, Frida, IL2CPP, Flutter & Dump Hub",
                "Native & Runtime RE",
                "[Target Running App (Shizuku / Root)] -> [Inspect PID / Logs / Maps]\n"
                        + "    |-- Frida Gadget Injection -> Live Hook JS Inside APK\n"
                        + "    |-- ELF/SO ARM64 Disassembler & Hex Patch -> Safe Re-Sign",
                "Kya karta hai:\n"
                        + "- Non-root devices par Shizuku ke zariye terminal aur live process inspection.\n"
                        + "- IL2CPP dumper, libflutter.so SSL verification scanner, APK/DEX/Memory dump helper, aur ARM32/ARM64 hex viewer/patcher."
        ));

        list.add(new GuideSection(
                "8. Advanced Dual-Pane File Manager & Command Shell",
                "Productivity & Shell",
                "[Dual Panes (MT-Style)] <-> [ZIP / APK Streaming Inspector]\n"
                        + "[Terminal] -> [Auto Root / Shizuku / sh] -> [ANSI Clean + Persistent cd + 2500-Line Cap]",
                "Tips:\n"
                        + "- Terminal me `cd`, `clear`, `adb shell ...` shortcuts, bookmarks, search filter, aur log export bina UI hang ke kaam karte hain.\n"
                        + "- Built-in Update Manager se bundled tools / app builds check aur update kiye ja sakte hain."
        ));

        list.add(new GuideSection(
                "9. APK Flow & Live Flag Tracer (Running Side-by-Side)",
                "Architecture & Live Runtime",
                "[AndroidManifest + App DEX Classes (Max 3000)] -> [Fast Flow Cards]\n"
                        + "[Live Process Debugger] -> [Trace Foreground Activity + Pref Flags]",
                "Kya dikhata hai:\n"
                        + "- Heavy SDK noise (Google/Ads/OkHttp) skip karke fast flow cards aur flag/pref keys dikhata hai bina OOM crash ke.\n"
                        + "- App ke saath Live Process Debugger me `Trace Foreground Activity & Prefs` ya `Live Activity & Flag Observer` hook chala kar dekh sakte hain kaunsi screen aur flag control kar raha hai.\n"
                        + "- Right Menu Drawer me `Switch to Dark / Day Theme` se 1-tap theme switch karein."
        ));

        list.add(new GuideSection(
                "10. APK Performance & Stability Fixer",
                "Optimizer & Bug Repair",
                "[Check resources.arsc / 16KB Align / Exported / ABIs / DEX Debug]\n"
                        + "    -> [Slim Unused ABIs + Fix Alignment + Fix Manifest] -> [Re-Sign]",
                "Kya fix karta hai:\n"
                        + "- Compressed `resources.arsc`, unaligned `.so`, missing `android:exported`, aur redundant ABI bloat ko safely fix karke crash rokta hai aur size ghatata hai."
        ));

        return list;
    }
}
