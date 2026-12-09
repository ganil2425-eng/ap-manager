/*
 * Dex-Editor-Android an Advanced Dex Editor for Android
 * Copyright 2024-25, developer-krushna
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


 *     Please contact Krushna by email mt.modder.hub@gmail.com if you need
 *     additional information or have any questions
 */


package modder.hub.dexeditor.smali;


import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import com.android.tools.smali.smali.SmaliOptions;
import com.android.tools.smali.smali2.Smali;
import com.google.common.collect.ImmutableList;

import java.io.File;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;

/*
Author @developer-krushna
*/
public class Smali2Java {


    public static String translate(String smali, int version) throws Exception {
        if (smali == null || smali.trim().isEmpty()) {
            return "";
        }
        ClassDef classDef = Smali.assemble(smali, new SmaliOptions(), version);
        if (classDef == null) {
            return "// Failed to assemble smali class";
        }
        return decompileClassDef(classDef, version);
    }

    public static String translate(ClassDef classDef, int version) throws Exception {
        if (classDef == null) {
            return "// Class definition not found";
        }
        return decompileClassDef(classDef, version);
    }

    private static final java.util.Map<String, String> JAVA_LRU_CACHE =
            java.util.Collections.synchronizedMap(new java.util.LinkedHashMap<String, String>(48, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(java.util.Map.Entry<String, String> eldest) {
                    return size() > 48;
                }
            });

    private static String decompileClassDef(ClassDef classDef, int version) throws Exception {
        if (classDef == null) {
            return "// No class definition provided";
        }
        String cacheKey = version + ":" + classDef.getType() + ":" + classDef.hashCode();
        String cached = JAVA_LRU_CACHE.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        File tmp = File.createTempFile("cls", ".dex");
        File outDir = new File(tmp.getParentFile(), "jadx_cls_" + System.nanoTime());
        JadxDecompiler decompiler = null;
        try {
            DexPool pool = new DexPool(Opcodes.forDexVersion(version));
            pool.internClass(classDef);
            pool.writeTo(new FileDataStore(tmp));
            JadxArgs args = new JadxArgs();
            args.setSkipResources(true);
            args.setShowInconsistentCode(true);
            args.setDeobfuscationOn(false);
            args.setUseImports(true);
            int threads = Math.min(2, Math.max(1, Runtime.getRuntime().availableProcessors() / 2));
            args.setThreadsCount(threads);
            args.setOutDir(outDir);
            args.setInputFiles(ImmutableList.of(tmp));
            decompiler = new JadxDecompiler(args);
            decompiler.load();
            if (decompiler.getClasses().isEmpty()) {
                return DexFallbackDecompiler.decompile(classDef, null);
            }
            JavaClass jcls = decompiler.getClasses().iterator().next();
            jcls.decompile();
            String code = jcls.getCode();
            String result = (code != null && !code.trim().isEmpty())
                    ? code
                    : DexFallbackDecompiler.decompile(classDef, null);
            JAVA_LRU_CACHE.put(cacheKey, result);
            return result;
        } catch (Throwable t) {
            return DexFallbackDecompiler.decompile(classDef, t);
        } finally {
            if (decompiler != null) {
                try {
                    decompiler.close();
                } catch (Throwable ignored) {}
            }
            tmp.delete();
            deleteDirQuiet(outDir);
        }
    }

    private static void deleteDirQuiet(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] children = dir.listFiles();
        if (children != null) {
            for (File c : children) {
                if (c.isDirectory()) deleteDirQuiet(c);
                else c.delete();
            }
        }
        dir.delete();
    }

}
