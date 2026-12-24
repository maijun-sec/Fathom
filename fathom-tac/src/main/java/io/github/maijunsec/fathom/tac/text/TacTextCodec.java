/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.tac.text;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Parses the {@code .tac} text format back into a {@link TacProgram}.
 *
 * <p>v1 implementation: a minimal hand-written parser that recognises the
 * subset emitted by {@link TacTextWriter}. The ANTLR4 grammar in
 * {@code Tac.g4} is the canonical definition; this codec is a quick
 * pragmatic reader used by {@link TacTextRoundTripTest}.</p>
 */
public final class TacTextCodec {

    private final String src;
    private int pos;

    public TacTextCodec(String src) {
        this.src = src == null ? "" : src;
        this.pos = 0;
    }

    public static TacProgram read(Path file) throws IOException {
        return new TacTextCodec(Files.readString(file, StandardCharsets.UTF_8)).parseProgram();
    }

    public TacProgram parseProgram() {
        TacProgram prog = new TacProgram();
        while (pos < src.length()) {
            skipWs();
            if (pos >= src.length()) break;
            if (peek("function")) {
                prog.addFunction(parseFunction());
            } else if (src.charAt(pos) == '@') {
                // global — skip for now (no round-trip of globals in v1)
                int nl = src.indexOf('\n', pos);
                pos = nl < 0 ? src.length() : nl + 1;
            } else {
                int nl = src.indexOf('\n', pos);
                pos = nl < 0 ? src.length() : nl + 1;
            }
        }
        return prog;
    }

    private TacFunction parseFunction() {
        expect("function");
        skipWs();
        String name = parseIdent();
        expect("(");
        List<TacOperand.TacVar> params = new ArrayList<>();
        skipWs();
        if (!peek(")")) {
            while (true) {
                TacOperand.TacVar p = parseVarOperand();
                params.add(p);
                skipWs();
                if (peek(",")) { pos++; skipWs(); continue; }
                break;
            }
        }
        expect(")");
        expect("{");
        TacFunction fn = new TacFunction(name, TacType.UNKNOWN, params);
        while (pos < src.length()) {
            skipWs();
            if (pos >= src.length()) break;
            if (peek("}")) { pos++; break; }
            // block label
            String label = parseIdent();
            expect(":");
            TacBasicBlock block = new TacBasicBlock(label);
            // Read instructions until next label or '}'
            while (pos < src.length()) {
                skipWs();
                if (pos >= src.length()) break;
                char c = src.charAt(pos);
                if (c == '}') break;
                // A label: ident followed by ':' on this line
                if (Character.isLetter(c) || c == '_') {
                    int save = pos;
                    String maybeLabel = readIdent();
                    skipWs();
                    if (pos < src.length() && src.charAt(pos) == ':') {
                        // It's a new label — push back
                        pos = save;
                        break;
                    }
                    // Not a label — rewind
                    pos = save;
                }
                String line = readLine();
                if (line == null || line.isBlank()) continue;
                TacInstruction ins = parseInstruction(line);
                if (ins != null) block.appendInstruction(ins);
            }
            fn.addBlock(block);
        }
        // Naive CFG: wire successors from Goto / Branch / Switch / Return.
        wireBasicEdges(fn);
        return fn;
    }

    private TacInstruction parseInstruction(String line) {
        line = line.trim();
        if (line.isEmpty() || line.startsWith("//")) return null;
        if (line.endsWith(":")) return new TacInstruction.Label(line.substring(0, line.length() - 1));
        if (line.startsWith("return")) {
            if (line.length() > 6) return new TacInstruction.Return(parseOperand(line.substring(7).trim()));
            return new TacInstruction.Return(null);
        }
        if (line.startsWith("goto ")) return new TacInstruction.Goto(line.substring(5).trim());
        if (line.startsWith("// ")) return new TacInstruction.Comment(line.substring(3));
        if (line.startsWith("nop")) return new TacInstruction.Nop();
        if (line.startsWith("if ")) {
            // if <cond> goto <L1> else goto <L2>
            String[] parts = line.split("\\s+");
            // parts: ["if", "<cond>", "goto", "<L1>", "else", "goto", "<L2>"]
            return new TacInstruction.Branch(parseOperand(parts[1]), parts[3], parts[6]);
        }
        if (line.startsWith("alloca ") || line.contains(" = alloca ")) {
            // tgt = alloca type, name, alignment
            String[] halves = line.split(" = ", 2);
            TacOperand.TacVar dst = parseVarOperand(halves[0]);
            // type may be qualified; we don't decode it here
            return new TacInstruction.Alloca(dst, TacType.UNKNOWN, "v", 0, false);
        }
        if (line.contains(" = ")) {
            String[] halves = line.split(" = ", 2);
            String lhs = halves[0];
            String rhs = halves[1];
            // Try to parse RHS into a known instruction shape.
            return parseRhs(lhs, rhs);
        }
        return null;
    }

    private TacInstruction parseRhs(String lhs, String rhs) {
        TacOperand.TacVar dst = parseVarOperand(lhs);
        rhs = rhs.trim();
        if (rhs.endsWith(";")) rhs = rhs.substring(0, rhs.length() - 1);
        rhs = rhs.trim();
        // binary op: "<lhs> <op> <rhs>"
        if (rhs.contains(" + ") || rhs.contains(" - ") || rhs.contains(" * ") || rhs.contains(" / ")
                || rhs.contains(" % ") || rhs.contains(" & ") || rhs.contains(" | ")
                || rhs.contains(" ^ ") || rhs.contains(" << ") || rhs.contains(" >> ")
                || rhs.contains(" == ") || rhs.contains(" != ") || rhs.contains(" < ")
                || rhs.contains(" <= ") || rhs.contains(" > ") || rhs.contains(" >= ")
                || rhs.contains(" && ") || rhs.contains(" || ")) {
            // Find binary op by scanning
            String[][] ops = {{"+","-","*","/","%","&","|","^","<<",">>","==","!=","<","<=",">",">=","&&","||"}};
            for (String op : new String[]{"==","!=","<=",">=","&&","||","<<",">>","+","-","*","/","%","&","|","^","<",">"}) {
                int idx = rhs.indexOf(" " + op + " ");
                if (idx >= 0) {
                    String l = rhs.substring(0, idx);
                    String r = rhs.substring(idx + op.length() + 2);
                    return new TacInstruction.BinaryOp(dst, io.github.maijunsec.fathom.tac.ir.BinaryOperator.valueOf(opToEnum(op)), parseOperand(l), parseOperand(r));
                }
            }
        }
        // unary op: "<op> <operand>"
        if (rhs.startsWith("- ") || rhs.startsWith("+ ") || rhs.startsWith("! ") || rhs.startsWith("~ ")) {
            String op = rhs.substring(0, 1);
            String rest = rhs.substring(2);
            return new TacInstruction.UnaryOp(dst, io.github.maijunsec.fathom.tac.ir.UnaryOperator.valueOf(unaryOpToEnum(op)), parseOperand(rest));
        }
        // load
        if (rhs.startsWith("*(")) {
            return new TacInstruction.Load(dst, parseOperand(rhs.substring(2, rhs.length() - 1)));
        }
        // store would not appear as RHS
        // simple assign / cast
        if (rhs.startsWith("(")) {
            int end = rhs.indexOf(')', 1);
            if (end > 0) {
                return new TacInstruction.Cast(dst, TacType.UNKNOWN, parseOperand(rhs.substring(end + 1).trim()));
            }
        }
        return new TacInstruction.Assign(dst, parseOperand(rhs));
    }

    private static String opToEnum(String s) {
        return switch (s) {
            case "==" -> "EQ"; case "!=" -> "NE"; case "<=" -> "LE"; case ">=" -> "GE";
            case "&&" -> "LOGICAL_AND"; case "||" -> "LOGICAL_OR";
            case "<<" -> "SHL"; case ">>" -> "SHR";
            case "+" -> "PLUS"; case "-" -> "MINUS"; case "*" -> "MULT"; case "/" -> "DIV";
            case "%" -> "MOD"; case "&" -> "BITAND"; case "|" -> "BITOR"; case "^" -> "BITXOR";
            case "<" -> "LT"; case ">" -> "GT";
            default -> "PLUS";
        };
    }
    private static String unaryOpToEnum(String s) {
        return switch (s) { case "-" -> "MINUS"; case "+" -> "PLUS"; case "!" -> "NOT"; case "~" -> "BITNOT"; default -> "PLUS"; };
    }

    private TacOperand parseOperand(String s) {
        s = s.trim();
        if (s.startsWith("\"")) return new TacOperand.TacConst(s.substring(1, s.length() - 1), TacType.UNKNOWN);
        if (s.equals("true"))  return new TacOperand.TacConst(Boolean.TRUE, TacType.UNKNOWN);
        if (s.equals("false")) return new TacOperand.TacConst(Boolean.FALSE, TacType.UNKNOWN);
        if (s.equals("null"))  return new TacOperand.TacConst(TacOperand.TacConst.NULL, TacType.UNKNOWN);
        if (s.matches("-?\\d+\\.\\d+")) return new TacOperand.TacConst(Double.parseDouble(s), TacType.UNKNOWN);
        if (s.matches("-?\\d+")) return new TacOperand.TacConst(Long.parseLong(s), TacType.UNKNOWN);
        return parseVarOperand(s);
    }

    private TacOperand.TacVar parseVarOperand() { return parseVarOperand(null); }

    private TacOperand.TacVar parseVarOperand(String s) {
        if (s == null) {
            skipWs();
            s = readIdent();
        } else {
            s = s.trim();
        }
        // form: "name_version"
        int u = s.lastIndexOf('_');
        String name; int version;
        if (u > 0 && u < s.length() - 1) {
            try { version = Integer.parseInt(s.substring(u + 1)); name = s.substring(0, u); }
            catch (NumberFormatException e) { name = s; version = 0; }
        } else {
            name = s; version = 0;
        }
        return new TacOperand.TacVar(name, version, TacType.UNKNOWN);
    }

    // --- helpers -----------------------------------------------------------

    private boolean peek(String s) {
        skipWs();
        return src.regionMatches(pos, s, 0, s.length());
    }

    private void expect(String s) {
        skipWs();
        if (!src.regionMatches(pos, s, 0, s.length())) {
            throw new RuntimeException("expected '" + s + "' at " + pos);
        }
        pos += s.length();
    }

    private String parseIdent() {
        skipWs();
        return readIdent();
    }

    private String readIdent() {
        int start = pos;
        while (pos < src.length()) {
            char c = src.charAt(pos);
            if (Character.isLetterOrDigit(c) || c == '_') pos++;
            else break;
        }
        return src.substring(start, pos);
    }

    private void skipWs() {
        while (pos < src.length() && Character.isWhitespace(src.charAt(pos))) pos++;
    }

    private String readLine() {
        int nl = src.indexOf('\n', pos);
        if (nl < 0) {
            String r = src.substring(pos);
            pos = src.length();
            return r;
        }
        String r = src.substring(pos, nl);
        pos = nl + 1;
        return r;
    }

    /** Naive successor-edge wiring so a parsed program has a working CFG. */
    private void wireBasicEdges(TacFunction fn) {
        TacBasicBlock prev = null;
        for (TacBasicBlock block : fn.blocks()) {
            if (prev != null) {
                if (prev.isTerminated()) {
                    // no fall-through
                } else {
                    fn.wire(prev.label(), block.label());
                }
            }
            prev = block;
        }
    }
}