package io.github.abdurazaaqmohammed.feature.arm64;

import io.github.abdurazaaqmohammed.feature.apk.nativelib.ElfParser;
import io.github.abdurazaaqmohammed.feature.arm64.util.CppDemangler;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java structural pseudocode lifter for ARM64 (AArch64) & ARM32/Thumb functions.
 * Resolves branch/call targets against ELF symbols, tracks ADRP+ADD / ADR page pairs to
 * inline .rodata string literals, and emits readable C/C++ control flow.
 */
public final class NativePseudoDecompiler {

    private static final Pattern HEX_ADDR = Pattern.compile("0x([0-9a-fA-F]+)");
    private static final Pattern PAGE_IMM = Pattern.compile("#?(0x[0-9a-fA-F]+|\\d+)");

    private NativePseudoDecompiler() {
    }

    public static String decompile(
            Arm64Function fn,
            List<Arm64Instruction> instructions,
            Map<Long, String> symbolMap,
            List<ElfParser.ElfString> strings,
            boolean isArm64
    ) {
        if (fn == null) return "// No function selected\n";
        List<Arm64Instruction> insts = instructions != null ? new ArrayList<>(instructions) : new ArrayList<>();

        Map<Long, String> strByAddr = new HashMap<>();
        if (strings != null) {
            for (ElfParser.ElfString s : strings) {
                if (s != null && s.vaddr > 0 && s.value != null) {
                    strByAddr.put(s.vaddr, s.value);
                }
            }
        }

        // Collect all internal jump targets so we only emit labels where actually branched to.
        long fnStart = fn.vaddr;
        long fnEnd = fn.size > 0 ? fn.vaddr + fn.size : Long.MAX_VALUE;
        Set<Long> jumpTargets = new HashSet<>();
        for (Arm64Instruction inst : insts) {
            if (inst == null || inst.mnemonic == null) continue;
            String mn = inst.mnemonic.toUpperCase(Locale.ROOT);
            if (isJumpMnemonic(mn)) {
                long target = parseLastHex(inst.fullAsm);
                if (target >= fnStart && target < fnEnd) {
                    jumpTargets.add(target);
                }
            }
        }

        StringBuilder out = new StringBuilder(Math.max(512, insts.size() * 48));
        String display = fn.getDisplayName();
        String demangled = (fn.demangledName != null && !fn.demangledName.isEmpty())
                ? fn.demangledName
                : CppDemangler.demangle(fn.name);

        out.append("// Architecture: ").append(isArm64 ? "AArch64 (64-bit)" : (fn.isThumb ? "ARMv7 Thumb" : "ARMv7 A32")).append('\n');
        out.append("// Symbol: ").append(fn.name != null ? fn.name : "sub_" + Long.toHexString(fn.vaddr)).append('\n');
        out.append("// Address: ").append(fn.getFormattedAddress())
                .append("  |  Offset: ").append(fn.getFormattedOffset())
                .append("  |  Size: ").append(fn.size).append(" bytes\n");
        if (insts.isEmpty()) {
            out.append("\n// No decoded instructions loaded for this function.\n");
            return out.toString();
        }

        out.append('\n');
        out.append(buildSignature(display, demangled, fn.name, isArm64)).append(" {\n");

        Map<String, Long> adrpPages = new HashMap<>();
        Map<String, String> knownConstExpr = new HashMap<>();
        String lastCmp = null;

        for (Arm64Instruction inst : insts) {
            if (inst == null) continue;
            if (jumpTargets.contains(inst.address)) {
                out.append(String.format(Locale.ROOT, "\nloc_%X:\n", inst.address));
            }
            String line = translateInstruction(
                    inst, fnStart, fnEnd, symbolMap, strByAddr,
                    adrpPages, knownConstExpr, isArm64
            );
            String mn = inst.mnemonic != null ? inst.mnemonic.toUpperCase(Locale.ROOT) : "";
            if ("CMP".equals(mn) || "CMN".equals(mn) || "TST".equals(mn)) {
                lastCmp = buildComparison(mn, splitArgs(inst.fullAsm));
                out.append("    // ").append(inst.fullAsm).append("  [").append(lastCmp).append("]\n");
                continue;
            }
            if (line != null && lastCmp != null && mn.startsWith("B.")) {
                String cond = condFromBranch(mn, lastCmp);
                long target = parseLastHex(inst.fullAsm);
                String targetLabel = target >= fnStart && target < fnEnd
                        ? String.format(Locale.ROOT, "loc_%X", target)
                        : resolveSymbolOrHex(target, symbolMap);
                out.append("    if (").append(cond).append(") goto ").append(targetLabel).append(";\n");
                continue;
            }
            if (line != null) {
                if (inst.isModified) {
                    out.append("    ").append(line).append("  // [PATCHED]\n");
                } else {
                    out.append("    ").append(line).append('\n');
                }
            }
        }

        out.append("}\n");
        return out.toString();
    }

    private static String buildSignature(String display, String demangled, String rawName, boolean isArm64) {
        String word = isArm64 ? "int64_t" : "int32_t";
        if (rawName != null && rawName.startsWith("Java_")) {
            String jniName = rawName.replace('_', '.');
            return word + " " + sanitizeIdent(rawName) + "(JNIEnv* env, jobject thiz, ...) /* " + jniName + " */";
        }
        if ("JNI_OnLoad".equals(rawName)) {
            return "jint JNI_OnLoad(JavaVM* vm, void* reserved)";
        }
        if (demangled != null && demangled.contains("(") && demangled.contains(")")) {
            return word + " " + demangled;
        }
        String r0 = isArm64 ? "x0" : "r0";
        String r1 = isArm64 ? "x1" : "r1";
        String r2 = isArm64 ? "x2" : "r2";
        return word + " " + sanitizeIdent(display != null ? display : "sub_fn")
                + "(" + word + " " + r0 + ", " + word + " " + r1 + ", " + word + " " + r2 + ")";
    }

    private static String sanitizeIdent(String s) {
        if (s == null || s.isEmpty()) return "sub_unknown";
        return s.replaceAll("[^a-zA-Z0-9_:]", "_");
    }

    private static String translateInstruction(
            Arm64Instruction inst,
            long fnStart,
            long fnEnd,
            Map<Long, String> symbolMap,
            Map<Long, String> strByAddr,
            Map<String, Long> adrpPages,
            Map<String, String> knownConstExpr,
            boolean isArm64
    ) {
        String raw = inst.fullAsm != null ? inst.fullAsm.trim() : "";
        String mn = inst.mnemonic != null ? inst.mnemonic.toUpperCase(Locale.ROOT) : "";
        List<String> args = splitArgs(raw);

        // Ignore prologue/epilogue stack noise into compact comments so core logic stays readable
        if ("NOP".equals(mn) || "HINT".equals(mn) || "BTI".equals(mn) || "PACIASP".equals(mn) || "AUTIASP".equals(mn)) {
            return "// nop (" + raw + ")";
        }
        if (("STP".equals(mn) || "LDP".equals(mn) || "PUSH".equals(mn) || "POP".equals(mn))
                && (raw.toLowerCase(Locale.ROOT).contains("sp") || raw.toLowerCase(Locale.ROOT).contains("lr"))) {
            return "// stack: " + raw;
        }

        if ("RET".equals(mn) || ("BX".equals(mn) && args.size() == 1 && "lr".equalsIgnoreCase(args.get(0)))) {
            String retReg = isArm64 ? "x0" : "r0";
            String c = knownConstExpr.get(retReg);
            if (c != null) return "return " + c + ";";
            return "return " + retReg + ";";
        }

        if ("BL".equals(mn) || "BLX".equals(mn) || "BLR".equals(mn)) {
            long target = parseLastHex(raw);
            String callee = target > 0 ? resolveSymbolOrHex(target, symbolMap) : (!args.isEmpty() ? args.get(0) : "fn_ptr");
            String retReg = isArm64 ? "x0" : "r0";
            String a0 = formatArg(isArm64 ? "x0" : "r0", knownConstExpr);
            String a1 = formatArg(isArm64 ? "x1" : "r1", knownConstExpr);
            String a2 = formatArg(isArm64 ? "x2" : "r2", knownConstExpr);
            knownConstExpr.remove(retReg);
            return retReg + " = " + callee + "(" + a0 + ", " + a1 + ", " + a2 + ");";
        }

        if ("B".equals(mn) && !args.isEmpty()) {
            long target = parseLastHex(raw);
            if (target >= fnStart && target < fnEnd) {
                return String.format(Locale.ROOT, "goto loc_%X;", target);
            }
            return "return " + resolveSymbolOrHex(target, symbolMap) + "(...); // tail call";
        }

        if ("CBZ".equals(mn) && args.size() >= 2) {
            long target = parseLastHex(args.get(1));
            return "if (" + regNorm(args.get(0)) + " == 0) goto " + jumpLabel(target, fnStart, fnEnd, symbolMap) + ";";
        }
        if ("CBNZ".equals(mn) && args.size() >= 2) {
            long target = parseLastHex(args.get(1));
            return "if (" + regNorm(args.get(0)) + " != 0) goto " + jumpLabel(target, fnStart, fnEnd, symbolMap) + ";";
        }
        if (("TBZ".equals(mn) || "TBNZ".equals(mn)) && args.size() >= 3) {
            long target = parseLastHex(args.get(2));
            String op = "TBZ".equals(mn) ? " == 0" : " != 0";
            return "if (((" + regNorm(args.get(0)) + " >> " + cleanImm(args.get(1)) + ") & 1)" + op + ") goto "
                    + jumpLabel(target, fnStart, fnEnd, symbolMap) + ";";
        }
        if (mn.startsWith("B") && mn.length() >= 3 && !mn.startsWith("BIC") && !mn.startsWith("BFC") && !mn.startsWith("BFI")) {
            long target = parseLastHex(raw);
            return "if (cond_" + mn.substring(1).toLowerCase(Locale.ROOT) + ") goto "
                    + jumpLabel(target, fnStart, fnEnd, symbolMap) + ";";
        }

        if ("ADRP".equals(mn) && args.size() >= 2) {
            long page = parseLastHex(args.get(1));
            String r = regKey(args.get(0));
            adrpPages.put(r, page);
            return "// page " + regNorm(args.get(0)) + " = 0x" + Long.toHexString(page);
        }

        if ("ADR".equals(mn) && args.size() >= 2) {
            long addr = parseLastHex(args.get(1));
            String dst = regNorm(args.get(0));
            String lit = lookupLiteral(addr, strByAddr, symbolMap);
            if (lit != null) {
                knownConstExpr.put(regKey(dst), lit);
                return dst + " = " + lit + ";";
            }
            return dst + " = (void*)0x" + Long.toHexString(addr) + ";";
        }

        if (("MOV".equals(mn) || "MOVZ".equals(mn) || "MOV.W".equals(mn)) && args.size() >= 2) {
            String dst = regNorm(args.get(0));
            String src = cleanImm(args.get(1));
            if (src.matches("-?\\d+|0x[0-9a-fA-F]+")) {
                knownConstExpr.put(regKey(dst), src);
            } else {
                String propagated = knownConstExpr.get(regKey(src));
                if (propagated != null) knownConstExpr.put(regKey(dst), propagated);
                else knownConstExpr.remove(regKey(dst));
            }
            return dst + " = " + src + ";";
        }
        if ("MOVN".equals(mn) || "MVN".equals(mn)) {
            if (args.size() >= 2) {
                String dst = regNorm(args.get(0));
                knownConstExpr.remove(regKey(dst));
                return dst + " = ~(" + cleanImm(args.get(1)) + ");";
            }
        }
        if ("MOVK".equals(mn) && args.size() >= 2) {
            return regNorm(args.get(0)) + " |= (" + cleanImm(args.get(1)) + ");";
        }

        if (("ADD".equals(mn) || "ADDS".equals(mn) || "ADD.W".equals(mn)) && args.size() >= 3) {
            String dst = regNorm(args.get(0));
            String src = regNorm(args.get(1));
            String immStr = cleanImm(args.get(2));
            Long page = adrpPages.get(regKey(src));
            if (page != null) {
                long off = parseImmNumber(immStr);
                if (off >= 0) {
                    long resolved = page + off;
                    String lit = lookupLiteral(resolved, strByAddr, symbolMap);
                    if (lit != null) {
                        knownConstExpr.put(regKey(dst), lit);
                        return dst + " = " + lit + ";";
                    }
                    return dst + " = (void*)0x" + Long.toHexString(resolved) + ";";
                }
            }
            knownConstExpr.remove(regKey(dst));
            if (dst.equals(src)) return dst + " += " + immStr + ";";
            return dst + " = " + src + " + " + immStr + ";";
        }

        if (("SUB".equals(mn) || "SUBS".equals(mn) || "SUB.W".equals(mn)) && args.size() >= 3) {
            String dst = regNorm(args.get(0));
            String src = regNorm(args.get(1));
            String rhs = cleanImm(args.get(2));
            if ("sp".equalsIgnoreCase(dst) || "sp".equalsIgnoreCase(src)) {
                return "// frame: " + raw;
            }
            knownConstExpr.remove(regKey(dst));
            if (dst.equals(src)) return dst + " -= " + rhs + ";";
            return dst + " = " + src + " - " + rhs + ";";
        }

        if (("MUL".equals(mn) || "MADD".equals(mn)) && args.size() >= 3) {
            String dst = regNorm(args.get(0));
            knownConstExpr.remove(regKey(dst));
            return dst + " = " + regNorm(args.get(1)) + " * " + regNorm(args.get(2)) + ";";
        }
        if (("SDIV".equals(mn) || "UDIV".equals(mn)) && args.size() >= 3) {
            String dst = regNorm(args.get(0));
            knownConstExpr.remove(regKey(dst));
            return dst + " = " + regNorm(args.get(1)) + " / " + regNorm(args.get(2)) + ";";
        }
        if (("AND".equals(mn) || "ANDS".equals(mn)) && args.size() >= 3) {
            return regNorm(args.get(0)) + " = " + regNorm(args.get(1)) + " & " + cleanImm(args.get(2)) + ";";
        }
        if ("ORR".equals(mn) && args.size() >= 3) {
            String a1 = regNorm(args.get(1));
            String a2 = cleanImm(args.get(2));
            if ("xzr".equalsIgnoreCase(a1) || "wzr".equalsIgnoreCase(a1)) {
                return regNorm(args.get(0)) + " = " + a2 + ";";
            }
            return regNorm(args.get(0)) + " = " + a1 + " | " + a2 + ";";
        }
        if ("EOR".equals(mn) && args.size() >= 3) {
            return regNorm(args.get(0)) + " = " + regNorm(args.get(1)) + " ^ " + cleanImm(args.get(2)) + ";";
        }
        if ("LSL".equals(mn) && args.size() >= 3) {
            return regNorm(args.get(0)) + " = " + regNorm(args.get(1)) + " << " + cleanImm(args.get(2)) + ";";
        }
        if (("LSR".equals(mn) || "ASR".equals(mn)) && args.size() >= 3) {
            return regNorm(args.get(0)) + " = " + regNorm(args.get(1)) + " >> " + cleanImm(args.get(2)) + ";";
        }
        if ("CSEL".equals(mn) && args.size() >= 4) {
            return regNorm(args.get(0)) + " = (" + args.get(3) + ") ? " + regNorm(args.get(1)) + " : " + regNorm(args.get(2)) + ";";
        }
        if ("CSET".equals(mn) && args.size() >= 2) {
            return regNorm(args.get(0)) + " = (" + args.get(1) + ") ? 1 : 0;";
        }

        if (mn.startsWith("LDR") && args.size() >= 2) {
            String dst = regNorm(args.get(0));
            String mem = formatMem(raw.substring(raw.indexOf(',') + 1).trim());
            knownConstExpr.remove(regKey(dst));
            String cast = loadCast(mn);
            return dst + " = *" + cast + "(" + mem + ");";
        }
        if (mn.startsWith("STR") && args.size() >= 2) {
            String src = regNorm(args.get(0));
            String mem = formatMem(raw.substring(raw.indexOf(',') + 1).trim());
            String cast = storeCast(mn);
            return "*" + cast + "(" + mem + ") = " + formatArg(src, knownConstExpr) + ";";
        }

        if ("SVC".equals(mn)) {
            return "syscall(" + (!args.isEmpty() ? cleanImm(args.get(0)) : "0") + ");";
        }

        return "// " + raw;
    }

    private static boolean isJumpMnemonic(String mn) {
        return "B".equals(mn) || mn.startsWith("B.") || "CBZ".equals(mn) || "CBNZ".equals(mn)
                || "TBZ".equals(mn) || "TBNZ".equals(mn)
                || ("BNE".equals(mn) || "BEQ".equals(mn) || "BLT".equals(mn) || "BGT".equals(mn)
                || "BLE".equals(mn) || "BGE".equals(mn) || "BMI".equals(mn) || "BPL".equals(mn));
    }

    private static List<String> splitArgs(String raw) {
        List<String> args = new ArrayList<>();
        if (raw == null || raw.isEmpty()) return args;
        int space = raw.indexOf(' ');
        if (space < 0) return args;
        String tail = raw.substring(space + 1).trim();
        int depth = 0;
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < tail.length(); i++) {
            char c = tail.charAt(i);
            if (c == '[' || c == '{') depth++;
            else if (c == ']' || c == '}') depth = Math.max(0, depth - 1);
            if (c == ',' && depth == 0) {
                args.add(cur.toString().trim());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        if (cur.length() > 0) args.add(cur.toString().trim());
        return args;
    }

    private static String buildComparison(String mn, List<String> args) {
        if (args.size() < 2) return mn;
        String a = regNorm(args.get(0));
        String b = cleanImm(args.get(1));
        if ("TST".equals(mn)) return "(" + a + " & " + b + ") vs 0";
        if ("CMN".equals(mn)) return "(" + a + " + " + b + ") vs 0";
        return a + " vs " + b;
    }

    private static String condFromBranch(String mn, String lastCmp) {
        String op;
        switch (mn) {
            case "B.EQ": op = "=="; break;
            case "B.NE": op = "!="; break;
            case "B.LT": case "B.LO": case "B.CC": op = "<"; break;
            case "B.LE": case "B.LS": op = "<="; break;
            case "B.GT": case "B.HI": op = ">"; break;
            case "B.GE": case "B.HS": case "B.CS": op = ">="; break;
            default: return mn + " /* " + lastCmp + " */";
        }
        int idx = lastCmp.indexOf(" vs ");
        if (idx > 0) {
            return lastCmp.substring(0, idx) + " " + op + " " + lastCmp.substring(idx + 4);
        }
        return lastCmp + " " + op + " 0";
    }

    private static String jumpLabel(long target, long fnStart, long fnEnd, Map<Long, String> symbolMap) {
        if (target >= fnStart && target < fnEnd) {
            return String.format(Locale.ROOT, "loc_%X", target);
        }
        return resolveSymbolOrHex(target, symbolMap);
    }

    private static String resolveSymbolOrHex(long addr, Map<Long, String> symbolMap) {
        if (addr <= 0) return "sub_unknown";
        if (symbolMap != null) {
            String sym = symbolMap.get(addr);
            if (sym == null) sym = symbolMap.get(addr & ~1L);
            if (sym != null && !sym.isEmpty()) {
                return sanitizeIdent(CppDemangler.demangle(sym));
            }
        }
        return "sub_" + Long.toHexString(addr);
    }

    private static String lookupLiteral(long addr, Map<Long, String> strByAddr, Map<Long, String> symbolMap) {
        String s = strByAddr.get(addr);
        if (s != null) {
            String esc = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
            if (esc.length() > 72) esc = esc.substring(0, 69) + "...";
            return "\"" + esc + "\"";
        }
        if (symbolMap != null) {
            String sym = symbolMap.get(addr);
            if (sym != null && !sym.isEmpty()) return "&" + sanitizeIdent(sym);
        }
        return null;
    }

    private static String regNorm(String r) {
        if (r == null) return "";
        String t = r.trim().toLowerCase(Locale.ROOT);
        if ("wzr".equals(t) || "xzr".equals(t)) return "0";
        return t;
    }

    private static String regKey(String r) {
        String t = regNorm(r);
        if (t.startsWith("w") && t.length() > 1 && Character.isDigit(t.charAt(1))) {
            return "x" + t.substring(1);
        }
        return t;
    }

    private static String cleanImm(String s) {
        if (s == null) return "0";
        String t = s.trim();
        if (t.startsWith("#")) t = t.substring(1).trim();
        return regNorm(t);
    }

    private static long parseLastHex(String text) {
        if (text == null) return -1;
        Matcher m = HEX_ADDR.matcher(text);
        long last = -1;
        while (m.find()) {
            try {
                last = Long.parseUnsignedLong(m.group(1), 16);
            } catch (Exception ignored) {
            }
        }
        return last;
    }

    private static long parseImmNumber(String s) {
        if (s == null || s.isEmpty()) return -1;
        Matcher m = PAGE_IMM.matcher(s.trim());
        if (!m.matches()) return -1;
        String num = m.group(1);
        try {
            if (num.startsWith("0x") || num.startsWith("0X")) {
                return Long.parseUnsignedLong(num.substring(2), 16);
            }
            return Long.parseLong(num);
        } catch (Exception e) {
            return -1;
        }
    }

    private static String formatMem(String mem) {
        if (mem == null) return "0";
        String m = mem.trim();
        if (m.startsWith("[") && m.endsWith("]")) {
            m = m.substring(1, m.length() - 1).trim();
        }
        return m.replace(", #", " + ").replace("#", "");
    }

    private static String loadCast(String mn) {
        if (mn.contains("B")) return "(uint8_t*)";
        if (mn.contains("H")) return "(uint16_t*)";
        return "(uintptr_t*)";
    }

    private static String storeCast(String mn) {
        if (mn.contains("B")) return "(uint8_t*)";
        if (mn.contains("H")) return "(uint16_t*)";
        return "(uintptr_t*)";
    }

    private static String formatArg(String reg, Map<String, String> knownConstExpr) {
        String c = knownConstExpr.get(regKey(reg));
        return c != null ? (reg + " /* " + c + " */") : reg;
    }
}
