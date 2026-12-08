package io.github.abdurazaaqmohammed.feature.arm64;

import io.github.abdurazaaqmohammed.feature.apk.nativelib.ElfParser;
import io.github.abdurazaaqmohammed.feature.apk.nativelib.InstructionDecoder;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Scans the {@code .text} section of an ARM64/ARM32 ELF binary for cross-references
 * ({@code BL}, {@code B}, {@code ADRP+ADD}, {@code ADR}) targeting a virtual address.
 */
public final class Arm64XrefHelper {

    public static final class XrefHit {
        public final long pc;
        public final String kind;
        public final String functionName;
        public final long functionOffset;

        XrefHit(long pc, String kind, String functionName, long functionOffset) {
            this.pc = pc;
            this.kind = kind;
            this.functionName = functionName;
            this.functionOffset = functionOffset;
        }

        public String formatDisplay() {
            String loc = (functionName != null && !functionName.isEmpty())
                    ? String.format(Locale.ROOT, "%s + 0x%X", functionName, Math.max(0L, functionOffset))
                    : String.format(Locale.ROOT, "0x%08X", pc);
            return String.format(Locale.ROOT, "%s  [%s @ 0x%08X]", loc, kind, pc);
        }
    }

    private Arm64XrefHelper() {
    }

    public static List<XrefHit> findXrefs(
            File soFile,
            long rawTargetVaddr,
            boolean isArm64,
            List<Arm64Function> functions,
            int maxResults
    ) throws IOException {
        List<XrefHit> hits = new ArrayList<>();
        if (soFile == null || !soFile.isFile() || rawTargetVaddr <= 0) return hits;

        long target = isArm64 ? rawTargetVaddr : (rawTargetVaddr & ~1L);
        try (RandomAccessFile raf = new RandomAccessFile(soFile, "r");
             ElfParser elf = new ElfParser(raf)) {
            ElfParser.Section text = elf.section(".text");
            if (text == null || text.size <= 0) return hits;

            int readSize = (int) Math.min(text.size, 24L * 1024 * 1024);
            byte[] code = elf.readBytes(text.offset, readSize);

            if (isArm64) {
                for (int i = 0; i + 3 < code.length && hits.size() < maxResults; i += 4) {
                    long pc = text.addr + i;
                    int op = InstructionDecoder.u32pub(code, i);
                    if ((op >>> 26) == 0b100101) { // BL
                        long dest = pc + (InstructionDecoder.sextpub(op & 0x3FFFFFF, 26) << 2);
                        if (dest == target) addHit(hits, pc, "BL", functions);
                    } else if ((op >>> 26) == 0b000101) { // B
                        long dest = pc + (InstructionDecoder.sextpub(op & 0x3FFFFFF, 26) << 2);
                        if (dest == target) addHit(hits, pc, "B", functions);
                    } else if ((op & 0x9F000000) == 0x10000000) { // ADR
                        long immlo = (op >>> 29) & 0x3L;
                        long immhi = (op >>> 5) & 0x7FFFFL;
                        long imm = InstructionDecoder.sextpub((immhi << 2) | immlo, 21);
                        if (pc + imm == target) addHit(hits, pc, "ADR", functions);
                    } else if ((op & 0x9F000000) == 0x90000000) { // ADRP + ADD
                        long immlo = (op >>> 29) & 0x3L;
                        long immhi = (op >>> 5) & 0x7FFFFL;
                        long page = (pc & ~0xFFFL) + (InstructionDecoder.sextpub((immhi << 2) | immlo, 21) << 12);
                        int rd = op & 0x1F;
                        for (int j = i + 4; j < Math.min(i + 36, code.length - 3); j += 4) {
                            int op2 = InstructionDecoder.u32pub(code, j);
                            if ((op2 & 0xFF800000) == 0x91000000
                                    && (op2 & 0x1F) == rd && ((op2 >>> 5) & 0x1F) == rd) {
                                long imm12 = (op2 >>> 10) & 0xFFFL;
                                if (page + imm12 == target) {
                                    addHit(hits, pc, "ADRP+ADD", functions);
                                }
                                break;
                            }
                        }
                    }
                }
            } else {
                for (int i = 0; i + 3 < code.length && hits.size() < maxResults; i += 4) {
                    long pc = text.addr + i;
                    int op = InstructionDecoder.u32pub(code, i);
                    if ((op & 0x0F000000) == 0x0B000000) { // A32 BL
                        long dest = pc + 8L + (InstructionDecoder.sextpub(op & 0xFFFFFF, 24) << 2);
                        if (dest == target) addHit(hits, pc, "BL", functions);
                    }
                }
            }
        }
        return hits;
    }

    private static void addHit(List<XrefHit> out, long pc, String kind, List<Arm64Function> functions) {
        String fnName = null;
        long fnOff = 0;
        if (functions != null) {
            for (Arm64Function f : functions) {
                if (f != null && f.size > 0 && pc >= f.vaddr && pc < f.vaddr + f.size) {
                    fnName = f.getDisplayName();
                    fnOff = pc - f.vaddr;
                    break;
                }
            }
        }
        out.add(new XrefHit(pc, kind, fnName, fnOff));
    }
}
