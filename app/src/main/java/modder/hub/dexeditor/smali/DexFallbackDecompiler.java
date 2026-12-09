package modder.hub.dexeditor.smali;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction11n;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction21s;
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction31i;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.StringReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;

/**
 * Lightweight deterministic Dalvik-to-Java fallback renderer.
 *
 * <p>Guarantees Java view never crashes when JADX hits a {@link LinkageError},
 * desugaring conflict, or malformed/obfuscated bytecode. Emits clean, editable
 * Java declarations compatible with {@link JavaPatchBridge}.</p>
 */
public final class DexFallbackDecompiler {

    private DexFallbackDecompiler() {}

    public static String decompile(ClassDef classDef, Throwable cause) {
        if (classDef == null) {
            return "// Unable to decompile null class.\n";
        }
        StringBuilder sb = new StringBuilder(2048);
        String fqcn = descriptorToJava(classDef.getType());
        int lastDot = fqcn.lastIndexOf('.');
        String pkg = lastDot > 0 ? fqcn.substring(0, lastDot) : "";
        String simpleName = lastDot > 0 ? fqcn.substring(lastDot + 1) : fqcn;

        if (!pkg.isEmpty()) {
            sb.append("package ").append(pkg).append(";\n\n");
        }
        if (cause != null) {
            sb.append("// [AP Manager Fallback Decompiler] JADX skipped: ")
                    .append(cause.getClass().getSimpleName())
                    .append(cause.getMessage() != null ? " (" + sanitizeLine(cause.getMessage()) + ")" : "")
                    .append("\n");
            sb.append("// You can still edit return values or strings below and Save via Java Patch Bridge.\n\n");
        }

        sb.append(formatClassModifiers(classDef.getAccessFlags()));
        if (AccessFlags.INTERFACE.isSet(classDef.getAccessFlags())) {
            sb.append("interface ");
        } else if (AccessFlags.ENUM.isSet(classDef.getAccessFlags())) {
            sb.append("enum ");
        } else {
            sb.append("class ");
        }
        sb.append(simpleName);

        String superType = classDef.getSuperclass();
        if (superType != null && !"Ljava/lang/Object;".equals(superType)
                && !AccessFlags.INTERFACE.isSet(classDef.getAccessFlags())) {
            sb.append(" extends ").append(descriptorToJava(superType));
        }
        boolean firstIface = true;
        for (String iface : classDef.getInterfaces()) {
            if ("Ljava/lang/annotation/Annotation;".equals(iface)) continue;
            sb.append(firstIface ? (AccessFlags.INTERFACE.isSet(classDef.getAccessFlags()) ? " extends " : " implements ") : ", ");
            sb.append(descriptorToJava(iface));
            firstIface = false;
        }
        sb.append(" {\n\n");

        for (Field f : classDef.getFields()) {
            sb.append("    ").append(formatMemberModifiers(f.getAccessFlags()))
                    .append(descriptorToJava(f.getType())).append(" ")
                    .append(f.getName()).append(";\n");
        }
        if (classDef.getFields().iterator().hasNext()) {
            sb.append('\n');
        }

        for (Method m : classDef.getMethods()) {
            appendMethod(sb, simpleName, m);
        }

        sb.append("}\n");
        return sb.toString();
    }

    private static void appendMethod(StringBuilder sb, String simpleName, Method m) {
        for (Annotation ann : m.getAnnotations()) {
            String annType = descriptorToJava(ann.getType());
            if ("java.lang.Override".equals(annType)) {
                sb.append("    @Override\n");
            }
        }
        sb.append("    ").append(formatMemberModifiers(m.getAccessFlags()));
        String name = m.getName();
        if ("<clinit>".equals(name)) {
            sb.append("static");
        } else if ("<init>".equals(name)) {
            sb.append(simpleName).append("(");
            appendParams(sb, m);
            sb.append(")");
        } else {
            sb.append(descriptorToJava(m.getReturnType())).append(" ")
                    .append(name).append("(");
            appendParams(sb, m);
            sb.append(")");
        }

        MethodImplementation impl = m.getImplementation();
        if (impl == null || AccessFlags.ABSTRACT.isSet(m.getAccessFlags()) || AccessFlags.NATIVE.isSet(m.getAccessFlags())) {
            sb.append(";\n\n");
            return;
        }
        sb.append(" {\n");
        appendPseudoStatements(sb, m, impl);
        sb.append("    }\n\n");
    }

    private static void appendParams(StringBuilder sb, Method m) {
        int idx = 0;
        for (MethodParameter p : m.getParameters()) {
            if (idx > 0) sb.append(", ");
            String pName = p.getName();
            if (pName == null || pName.isEmpty()) pName = "p" + idx;
            sb.append(descriptorToJava(p.getType())).append(" ").append(pName);
            idx++;
        }
    }

    private static void appendPseudoStatements(StringBuilder sb, Method m, MethodImplementation impl) {
        int count = 0;
        String lastLiteral = null;
        for (Instruction ins : impl.getInstructions()) {
            String opName = ins.getOpcode().name;
            if (ins instanceof ReferenceInstruction) {
                Object ref = ((ReferenceInstruction) ins).getReference();
                if (ref instanceof StringReference) {
                    String val = ((StringReference) ref).getString();
                    lastLiteral = "\"" + escapeJava(val) + "\"";
                    sb.append("        // str: ").append(lastLiteral).append("\n");
                } else if (ref instanceof MethodReference) {
                    MethodReference mr = (MethodReference) ref;
                    sb.append("        ").append(shortType(mr.getDefiningClass()))
                            .append('.').append(mr.getName()).append("(...);\n");
                } else if (ref instanceof FieldReference) {
                    FieldReference fr = (FieldReference) ref;
                    if (opName.startsWith("sput") || opName.startsWith("iput")) {
                        sb.append("        ").append(shortType(fr.getDefiningClass()))
                                .append('.').append(fr.getName()).append(" = ...;\n");
                    }
                } else if (ref instanceof TypeReference && (opName.equals("new-instance") || opName.equals("check-cast"))) {
                    sb.append("        // ").append(opName).append(" ")
                            .append(descriptorToJava(((TypeReference) ref).getType())).append("\n");
                }
            } else if (ins instanceof Instruction11n) {
                lastLiteral = String.valueOf(((Instruction11n) ins).getNarrowLiteral());
            } else if (ins instanceof Instruction21s) {
                lastLiteral = String.valueOf(((Instruction21s) ins).getNarrowLiteral());
            } else if (ins instanceof Instruction31i) {
                lastLiteral = String.valueOf(((Instruction31i) ins).getNarrowLiteral());
            }

            if (++count >= 64) {
                sb.append("        // ... (switch to Smali view for full Dalvik bytecode)\n");
                break;
            }
        }

        String ret = m.getReturnType();
        if ("V".equals(ret)) {
            if (!"<clinit>".equals(m.getName()) && !"<init>".equals(m.getName())) {
                sb.append("        return;\n");
            }
        } else if ("Z".equals(ret)) {
            String boolVal = "1".equals(lastLiteral) ? "true" : "false";
            sb.append("        return ").append(boolVal).append(";\n");
        } else if ("I".equals(ret) || "S".equals(ret) || "B".equals(ret) || "C".equals(ret) || "J".equals(ret)) {
            String num = (lastLiteral != null && !lastLiteral.startsWith("\"")) ? lastLiteral : "0";
            sb.append("        return ").append(num).append("L".equals(ret) ? "L;\n" : ";\n");
        } else if ("F".equals(ret) || "D".equals(ret)) {
            sb.append("        return ").append("F".equals(ret) ? "0.0f;\n" : "0.0d;\n");
        } else if ("Ljava/lang/String;".equals(ret) && lastLiteral != null && lastLiteral.startsWith("\"")) {
            sb.append("        return ").append(lastLiteral).append(";\n");
        } else {
            sb.append("        return null;\n");
        }
    }

    public static String descriptorToJava(String desc) {
        if (desc == null || desc.isEmpty()) return "Object";
        int arrayDim = 0;
        while (arrayDim < desc.length() && desc.charAt(arrayDim) == '[') arrayDim++;
        String core = desc.substring(arrayDim);
        String base;
        switch (core) {
            case "V": base = "void"; break;
            case "Z": base = "boolean"; break;
            case "B": base = "byte"; break;
            case "S": base = "short"; break;
            case "C": base = "char"; break;
            case "I": base = "int"; break;
            case "J": base = "long"; break;
            case "F": base = "float"; break;
            case "D": base = "double"; break;
            default:
                if (core.startsWith("L") && core.endsWith(";")) {
                    base = core.substring(1, core.length() - 1).replace('/', '.').replace('$', '.');
                } else {
                    base = core.replace('/', '.');
                }
                break;
        }
        StringBuilder out = new StringBuilder(base);
        for (int i = 0; i < arrayDim; i++) out.append("[]");
        return out.toString();
    }

    private static String shortType(String desc) {
        String full = descriptorToJava(desc);
        int dot = full.lastIndexOf('.');
        return dot >= 0 ? full.substring(dot + 1) : full;
    }

    private static String formatClassModifiers(int flags) {
        StringBuilder sb = new StringBuilder();
        if (AccessFlags.PUBLIC.isSet(flags)) sb.append("public ");
        if (AccessFlags.ABSTRACT.isSet(flags) && !AccessFlags.INTERFACE.isSet(flags)) sb.append("abstract ");
        if (AccessFlags.FINAL.isSet(flags) && !AccessFlags.ENUM.isSet(flags)) sb.append("final ");
        return sb.toString();
    }

    private static String formatMemberModifiers(int flags) {
        StringBuilder sb = new StringBuilder();
        if (AccessFlags.PUBLIC.isSet(flags)) sb.append("public ");
        else if (AccessFlags.PROTECTED.isSet(flags)) sb.append("protected ");
        else if (AccessFlags.PRIVATE.isSet(flags)) sb.append("private ");
        if (AccessFlags.STATIC.isSet(flags)) sb.append("static ");
        if (AccessFlags.FINAL.isSet(flags)) sb.append("final ");
        if (AccessFlags.SYNCHRONIZED.isSet(flags)) sb.append("synchronized ");
        if (AccessFlags.ABSTRACT.isSet(flags)) sb.append("abstract ");
        if (AccessFlags.NATIVE.isSet(flags)) sb.append("native ");
        return sb.toString();
    }

    private static String escapeJava(String s) {
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    private static String sanitizeLine(String s) {
        return s.replace('\n', ' ').replace('\r', ' ');
    }
}
