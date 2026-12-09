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
import io.github.abdurazaaqmohammed.util.io.CopyUtil;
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

        if (getActivity() instanceof DexEditorActivity activity) {
            activity.setToolbarTitle(className.replace("/", "."));
            activity.setToolbarSubtitle(subtitle);
        }

        menuBtn.setOnClickListener(v -> {
            if (GraphFragment.this.getActivity() instanceof DexEditorActivity) {
                ((DexEditorActivity) GraphFragment.this.getActivity()).toggleDrawer();
            }
        });

        menuBtn.setOnLongClickListener(new View.OnLongClickListener() {
            private boolean onMenuItemClick(MenuItem menuItem) {
                int id = menuItem.getItemId();
                if (id == 5) { // Locate
                    if (GraphFragment.this.getActivity() instanceof DexEditorActivity) {
                        ((DexEditorActivity) GraphFragment.this.getActivity()).locateClass(className);
                    }
                } else {
                    Activity context = GraphFragment.this.requireActivity();
                    CopyUtil.copyToClipboard(context, menuItem.getTitle().toString());
                }
                return true;
            }

            @Override
            public boolean onLongClick(View v) {
                PopupMenu popupMenu = new PopupMenu(GraphFragment.this.requireContext(), v);
                Menu menu = popupMenu.getMenu();
                menu.add(1, 1, 1, title);
                menu.add(2, 2, 2, className.replace('/', '.'));
                menu.add(3, 3, 3, className);
                menu.add(4, 4, 4, "L" + className + ";");
                menu.add(5, 5, 5, "Locate");

                popupMenu.setOnMenuItemClickListener(new PopupMenu.OnMenuItemClickListener() {
                    @Override
                    public boolean onMenuItemClick(MenuItem menuItem) {
                        return onMenuItemClick(menuItem);
                    }
                });

                popupMenu.show();
                return true;
            }
        });

        WebView webView = view.findViewById(R.id.webView);
        WebSettings webSettings = webView.getSettings();
        webSettings.setJavaScriptEnabled(true);
        webSettings.setAllowFileAccess(true);
        webSettings.setBuiltInZoomControls(true);
        webSettings.setDisplayZoomControls(false);
        webSettings.setUseWideViewPort(true);
        webSettings.setLoadWithOverviewMode(true);
        webSettings.setDomStorageEnabled(false);

        webView.setWebViewClient(new android.webkit.WebViewClient() {
            @Override
            public boolean onRenderProcessGone(WebView view1, android.webkit.RenderProcessGoneDetail detail) {
                try {
                    view1.loadData("<html><body style='font-family:monospace;padding:16px;background:#141A20;color:#EAF0F6;'>Flowchart too large for WebView WASM memory. Try a smaller method or view in Smali/Java mode.</body></html>", "text/html", "UTF-8");
                } catch (Throwable ignored) {}
                return true;
            }
        });

        String safeDot = dotContent != null ? dotContent : "digraph Empty { empty [label=\"No graph data\"] }";
        boolean useLightFallback = safeDot.length() > 26000;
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

        String html = "<!DOCTYPE html>\n" +
                "<html>\n" +
                "<head>\n" +
                "    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n" +
                "    <style>\n" +
                "        body { margin: 0; padding: 10px; background: " + bgColor + "; color: " + fgColor + "; font-family: monospace; }\n" +
                "        #graph { width: 100%; text-align: center; }\n" +
                "        svg { width: 100%; height: auto; }\n" +
                (dark
                        ? "        svg { background: transparent; }\n"
                        + "        svg > g > polygon { fill: #141A20; }\n"
                        + "        svg text { fill: #EAF0F6; }\n"
                        + "        svg g.node polygon, svg g.node ellipse { fill: #202832; stroke: #42A5F5; }\n"
                        + "        svg g.node path { stroke: #42A5F5; }\n"
                        + "        svg g.edge path { stroke: #8CA0B3; }\n"
                        + "        svg g.edge polygon { fill: #8CA0B3; stroke: #8CA0B3; }\n"
                        + "        svg g.cluster polygon { fill: #1A222C; stroke: #3A4859; }\n"
                        : "") +
                "        .node-card { text-align:left; margin:8px auto; max-width:680px; padding:10px; border-radius:8px; background:" + cardBg + "; border:1px solid " + borderCol + "; white-space:pre-wrap; word-break:break-word; font-size:12px; }\n" +
                "        .edge-arrow { text-align:center; color:#42A5F5; font-size:12px; margin:2px 0; }\n" +
                "        .error { color: #FF6B6B; font-family: monospace; padding: 14px; text-align: left; border: 1px solid #FF6B6B; border-radius:8px; }\n" +
                "    </style>\n" +
                "</head>\n" +
                "<body>\n" +
                "    <div id=\"graph\">Rendering Flow Chart...</div>\n" +
                (useLightFallback ? "" : "    <script src=\"viz-standalone.js\"></script>\n") +
                "    <script>\n" +
                "        (function() {\n" +
                "            function b64ToUtf8(b64) {\n" +
                "                var bin = window.atob(b64);\n" +
                "                var bytes = new Uint8Array(bin.length);\n" +
                "                for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);\n" +
                "                return new TextDecoder('utf-8').decode(bytes);\n" +
                "            }\n" +
                "            var dot = b64ToUtf8('" + base64Dot + "');\n" +
                "            function renderLightweight(reason) {\n" +
                "                var out = '<div class=\"node-card\"><strong>AP Manager Low-RAM Flow View</strong><br/>' + reason + '</div>';\n" +
                "                var lines = dot.split(/\\r?\\n/);\n" +
                "                var count = 0;\n" +
                "                for (var i = 0; i < lines.length && count < 180; i++) {\n" +
                "                    var t = lines[i].trim();\n" +
                "                    if (!t || t.startsWith('digraph') || t === '}' || t.startsWith('node ') || t.startsWith('edge ')) continue;\n" +
                "                    var safe = t.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');\n" +
                "                    if (safe.indexOf('->') !== -1) out += '<div class=\"edge-arrow\">&#8595; ' + safe + '</div>';\n" +
                "                    else out += '<div class=\"node-card\">' + safe + '</div>';\n" +
                "                    count++;\n" +
                "                }\n" +
                "                document.getElementById('graph').innerHTML = out;\n" +
                "            }\n" +
                "            function render() {\n" +
                "                if (" + (useLightFallback ? "true" : "false") + " || typeof Viz === 'undefined') {\n" +
                "                    renderLightweight(" + (useLightFallback ? "'Large method auto-switched to crash-proof Low-RAM flow cards.'" : "'Using lightweight flow cards.'") + ");\n" +
                "                    return;\n" +
                "                }\n" +
                "                try {\n" +
                "                    Viz.instance().then(function(viz) {\n" +
                "                        var svg = viz.renderSVGElement(dot);\n" +
                "                        var graphDiv = document.getElementById('graph');\n" +
                "                        graphDiv.innerHTML = '';\n" +
                "                        graphDiv.appendChild(svg);\n" +
                "                    }).catch(function(err) {\n" +
                "                        renderLightweight('Switched to Low-RAM view (' + (err && err.message ? err.message : 'render error') + ')');\n" +
                "                    });\n" +
                "                } catch (e) {\n" +
                "                    renderLightweight('Switched to Low-RAM view');\n" +
                "                }\n" +
                "            }\n" +
                "            if (document.readyState === 'complete' || window.Viz) render();\n" +
                "            else window.addEventListener('load', render);\n" +
                "        })();\n" +
                "    </script>\n" +
                "</body>\n" +
                "</html>";

        webView.setBackgroundColor(dark ? 0xFF141A20 : 0xFFF5F7FA);
        webView.loadDataWithBaseURL("file:///android_asset/", html, "text/html", "UTF-8", null);
    }
}
