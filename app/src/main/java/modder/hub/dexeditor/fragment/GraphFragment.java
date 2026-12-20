/*
 * Dex-Editor-Android an Advanced Dex Editor for Android
 * Copyright 2024-26, developer-krushna
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 *     * Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *     * Redistributions in binary form must reproduce the above
 * copyright notice, this list of conditions and the following disclaimer
 * in the documentation and/or other materials provided with the
 * distribution.
 *     * Neither the name of developer-krushna nor the names of its
 * contributors may be used to endorse or promote products derived from
 * this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

package modder.hub.dexeditor.fragment;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.res.Configuration;
import android.os.Bundle;
import android.util.Base64;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.widget.PopupMenu;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;

import java.nio.charset.StandardCharsets;

import com.apmanager.app.R;
import io.github.ap_manager.util.io.CopyUtil;
import modder.hub.dexeditor.activity.DexEditorActivity;

/*
Author @developer-krushna
Viz.js 3.14.0
Copyright (c) 2023 Michael Daines

This distribution contains other software in object code form:
Graphviz https://www.graphviz.org
Expat https://libexpat.github.io
*/

public class GraphFragment extends Fragment {

    private String className;
    private String title;
    private String subtitle;
    private String dotContent;
    private WebView webView;

    public static GraphFragment newInstance(String className, String title, String subtitle, String dot) {
        GraphFragment fragment = new GraphFragment();
        Bundle args = new Bundle();
        args.putString("className", className);
        args.putString("title", title);
        args.putString("subtitle", subtitle);
        args.putString("dot", dot);
        fragment.setArguments(args);
        return fragment;
    }

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getArguments() != null) {
            className = getArguments().getString("className");
            title = getArguments().getString("title");
            subtitle = getArguments().getString("subtitle");
            dotContent = getArguments().getString("dot");
        }
    }

    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_graph_view, container, false);
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        View menuBtn = view.findViewById(R.id.linear_left);
        final String safeClass = className != null ? className : "";

        if (getActivity() instanceof DexEditorActivity activity) {
            activity.setToolbarTitle(safeClass.replace("/", "."));
            activity.setToolbarSubtitle(subtitle);
        }

        if (menuBtn != null) {
            menuBtn.setOnClickListener(v -> {
                if (GraphFragment.this.getActivity() instanceof DexEditorActivity) {
                    ((DexEditorActivity) GraphFragment.this.getActivity()).toggleDrawer();
                }
            });

            menuBtn.setOnLongClickListener(new View.OnLongClickListener() {
                private boolean handlePopupAction(MenuItem menuItem) {
                    int id = menuItem.getItemId();
                    if (id == 5) { // Locate
                        if (GraphFragment.this.getActivity() instanceof DexEditorActivity) {
                            ((DexEditorActivity) GraphFragment.this.getActivity()).locateClass(safeClass);
                        }
                    } else {
                        Activity context = GraphFragment.this.requireActivity();
                        CopyUtil.copyToClipboard(context, String.valueOf(menuItem.getTitle()));
                    }
                    return true;
                }

                @Override
                public boolean onLongClick(View v) {
                    PopupMenu popupMenu = new PopupMenu(GraphFragment.this.requireContext(), v);
                    Menu menu = popupMenu.getMenu();
                    menu.add(1, 1, 1, title != null ? title : safeClass);
                    menu.add(2, 2, 2, safeClass.replace('/', '.'));
                    menu.add(3, 3, 3, safeClass);
                    menu.add(4, 4, 4, "L" + safeClass + ";");
                    menu.add(5, 5, 5, "Locate");

                    popupMenu.setOnMenuItemClickListener(this::handlePopupAction);
                    popupMenu.show();
                    return true;
                }
            });
        }

        webView = view.findViewById(R.id.webView);
        WebSettings webSettings = webView.getSettings();
        webSettings.setJavaScriptEnabled(true);
        webSettings.setAllowFileAccess(false);
        webSettings.setAllowContentAccess(false);
        webSettings.setAllowFileAccessFromFileURLs(false);
        webSettings.setAllowUniversalAccessFromFileURLs(false);
        webSettings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        webSettings.setGeolocationEnabled(false);
        webSettings.setBuiltInZoomControls(true);
        webSettings.setDisplayZoomControls(false);
        webSettings.setUseWideViewPort(true);
        webSettings.setLoadWithOverviewMode(true);
        webSettings.setDomStorageEnabled(false);
        webSettings.setSaveFormData(false);

        webView.setWebViewClient(new android.webkit.WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view1, android.webkit.WebResourceRequest request) {
                return true; // Block external navigation inside inline flowchart canvas
            }

            @Override
            public boolean onRenderProcessGone(WebView view1, android.webkit.RenderProcessGoneDetail detail) {
                try {
                    view1.loadData("<html><body style='font-family:monospace;padding:16px;background:#141A20;color:#EAF0F6;'>Flowchart too large for WebView WASM memory. Try a smaller method or view in Smali/Java mode.</body></html>", "text/html", "UTF-8");
                } catch (Throwable ignored) {}
                return true;
            }
        });

        String safeDot = dotContent != null ? dotContent : "digraph Empty { empty [label=\"No graph data\"] }";
        String base64Dot = Base64.encodeToString(safeDot.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);

        boolean dark = true;
        if (getActivity() instanceof DexEditorActivity dexActivity) {
            dark = !dexActivity.isLightTheme();
        } else {
            dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                    == Configuration.UI_MODE_NIGHT_YES;
        }

        String fgColor = dark ? "#EAF0F6" : "#1B1B1F";
        String bgColor = dark ? "#141A20" : "#F5F7FA";
        String cardBg = dark ? "#202832" : "#FFFFFF";
        String borderCol = dark ? "#3A4859" : "#D0D7DE";
        String mutedCol = dark ? "#8FA3B8" : "#5B6B7D";

        String html = "<!DOCTYPE html>\n" +
                "<html>\n" +
                "<head>\n" +
                "    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n" +
                "    <style>\n" +
                "        body { margin: 0; padding: 12px; background: " + bgColor + "; color: " + fgColor + "; font-family: monospace; }\n" +
                "        .banner { display:flex; justify-content:space-between; align-items:center; gap:8px; margin:0 auto 12px; max-width:720px; padding:10px 12px; border-radius:10px; background:" + cardBg + "; border:1px solid " + borderCol + "; font-size:12px; }\n" +
                "        .pill { padding:3px 8px; border-radius:8px; background:#1E88E522; color:#42A5F5; font-weight:700; font-size:11px; }\n" +
                "        .flow-wrap { max-width:720px; margin:0 auto; display:flex; flex-direction:column; align-items:stretch; gap:4px; }\n" +
                "        .node-card { padding:9px 11px; border-radius:10px; background:" + cardBg + "; border:1px solid " + borderCol + "; white-space:pre-wrap; word-break:break-word; font-size:12px; line-height:1.4; }\n" +
                "        .node-ret { border-color:#FFA726; background:" + (dark ? "#2E2618" : "#FFF8E1") + "; }\n" +
                "        .node-if { border-color:#42A5F5; }\n" +
                "        .node-goto { border-color:#AB47BC; }\n" +
                "        .node-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:3px; color:" + mutedCol + "; font-size:11px; }\n" +
                "        .edge-row { display:flex; align-items:center; justify-content:center; gap:6px; padding:2px 0; font-size:11px; color:" + mutedCol + "; }\n" +
                "        .edge-badge { padding:2px 7px; border-radius:6px; font-weight:700; font-size:10.5px; }\n" +
                "        .e-green { background:#43A04726; color:#43A047; }\n" +
                "        .e-red { background:#E5393526; color:#EF5350; }\n" +
                "        .e-orange { background:#FB8C0026; color:#FB8C00; }\n" +
                "        .e-norm { background:#42A5F520; color:#42A5F5; }\n" +
                "    </style>\n" +
                "</head>\n" +
                "<body>\n" +
                "    <div id=\"graph\">Loading Control-Flow...</div>\n" +
                "    <script>\n" +
                "        (function() {\n" +
                "            function b64ToUtf8(b64) {\n" +
                "                var bin = window.atob(b64);\n" +
                "                var bytes = new Uint8Array(bin.length);\n" +
                "                for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);\n" +
                "                return new TextDecoder('utf-8').decode(bytes);\n" +
                "            }\n" +
                "            function esc(s) {\n" +
                "                return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');\n" +
                "            }\n" +
                "            function unescDot(s) {\n" +
                "                return s.replace(/\\\\([\"\\\\<>{}|])/g, '$1');\n" +
                "            }\n" +
                "            var dot = b64ToUtf8('" + base64Dot + "');\n" +
                "            var lines = dot.split(/\\r?\\n/);\n" +
                "            var nodes = {};\n" +
                "            var order = [];\n" +
                "            var edges = [];\n" +
                "            var curColor = 'black';\n" +
                "            for (var i = 0; i < lines.length; i++) {\n" +
                "                var t = lines[i].trim();\n" +
                "                if (!t || t.indexOf('digraph') === 0 || t === '}' || t.indexOf('node[') === 0) continue;\n" +
                "                var ec = t.match(/^edge\\[color=([a-z]+)\\]/i);\n" +
                "                if (ec) { curColor = ec[1].toLowerCase(); continue; }\n" +
                "                var nm = t.match(/^(node_\\d+|start)\\s*\\[label=\"([^\"]*)\"([^\\]]*)\\]/);\n" +
                "                if (nm) {\n" +
                "                    var id = nm[1];\n" +
                "                    var raw = unescDot(nm[2]);\n" +
                "                    var parts = raw.split('|<f1>');\n" +
                "                    var ln = parts[0].replace('<f0>', '');\n" +
                "                    var op = parts.length > 1 ? parts.slice(1).join('|') : ln;\n" +
                "                    if (!nodes[id]) order.push(id);\n" +
                "                    nodes[id] = { id: id, line: ln, code: op, isRet: nm[3].indexOf('yellow') !== -1 || op.indexOf('return') === 0 };\n" +
                "                    continue;\n" +
                "                }\n" +
                "                var em = t.match(/^(node_\\d+|start)->(node_\\d+|start)/);\n" +
                "                if (em) { edges.push({ from: em[1], to: em[2], color: curColor }); }\n" +
                "            }\n" +
                "            var outEdges = {};\n" +
                "            for (var j = 0; j < edges.length; j++) {\n" +
                "                var e = edges[j];\n" +
                "                if (!outEdges[e.from]) outEdges[e.from] = [];\n" +
                "                outEdges[e.from].push(e);\n" +
                "            }\n" +
                "            var html = '<div class=\"banner\"><strong>Control-Flow Graph (Fast Native View)</strong><span class=\"pill\">' + order.length + ' blocks / ' + edges.length + ' edges</span></div><div class=\"flow-wrap\">';\n" +
                "            for (var k = 0; k < order.length; k++) {\n" +
                "                var n = nodes[order[k]];\n" +
                "                var cls = 'node-card' + (n.isRet ? ' node-ret' : (n.code.indexOf('if-') === 0 ? ' node-if' : (n.code.indexOf('goto') === 0 ? ' node-goto' : '')));\n" +
                "                var tag = n.isRet ? 'RETURN' : (n.code.indexOf('if-') === 0 ? 'BRANCH' : (n.code.indexOf('goto') === 0 ? 'JUMP' : (n.code.indexOf('invoke-') === 0 ? 'CALL' : 'STEP')));\n" +
                "                html += '<div class=\"' + cls + '\"><div class=\"node-head\"><span>' + esc(n.id === 'start' ? 'ENTRY' : ('Line ' + n.line)) + '</span><span>' + tag + '</span></div><div>' + esc(n.code) + '</div></div>';\n" +
                "                var oe = outEdges[n.id] || [];\n" +
                "                if (oe.length > 0) {\n" +
                "                    html += '<div class=\"edge-row\">';\n" +
                "                    for (var m = 0; m < oe.length; m++) {\n" +
                "                        var ed = oe[m];\n" +
                "                        if (ed.color === 'white') continue;\n" +
                "                        var bc = ed.color === 'green' ? 'e-green' : (ed.color === 'red' ? 'e-red' : (ed.color === 'orange' ? 'e-orange' : 'e-norm'));\n" +
                "                        var lbl = ed.color === 'green' ? 'TRUE -> ' : (ed.color === 'red' ? 'FALSE -> ' : (ed.color === 'orange' ? 'GOTO -> ' : 'NEXT -> '));\n" +
                "                        var tgt = nodes[ed.to] && nodes[ed.to].line ? ('L' + nodes[ed.to].line) : ed.to;\n" +
                "                        html += '<span class=\"edge-badge ' + bc + '\">' + lbl + esc(tgt) + '</span>';\n" +
                "                    }\n" +
                "                    html += '</div>';\n" +
                "                }\n" +
                "            }\n" +
                "            html += '</div>';\n" +
                "            document.getElementById('graph').innerHTML = html;\n" +
                "        })();\n" +
                "    </script>\n" +
                "</body>\n" +
                "</html>";

        webView.setBackgroundColor(dark ? 0xFF141A20 : 0xFFF5F7FA);
        webView.loadDataWithBaseURL("file:///android_asset/", html, "text/html", "UTF-8", null);
    }

    @Override
    public void onDestroyView() {
        if (webView != null) {
            try {
                webView.stopLoading();
                webView.setWebViewClient(new android.webkit.WebViewClient());
                webView.loadUrl("about:blank");
                if (webView.getParent() instanceof ViewGroup vg) {
                    vg.removeView(webView);
                }
                webView.removeAllViews();
                webView.destroy();
            } catch (Throwable ignored) {}
            webView = null;
        }
        super.onDestroyView();
    }
}
