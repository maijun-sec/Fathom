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
package io.github.maijunsec.fathom.agent.tool.sanitizer;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.SourceMap;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Reports the guards and sanitisers that sit between a tainted value
 * and the sink it reaches.
 *
 * <h2>Why this tool exists</h2>
 *
 * <p>A finding that says "this value reaches the sink unchecked" is
 * wrong whenever something between the source and the sink took the
 * value out of harm's way — a branch that rejects it, a call that
 * escapes it, an assignment that replaces it with a constant. The
 * analysis has to be told about those, because it cannot see them
 * across a call boundary, and a value that escapes in the callee is
 * not the value that reaches the sink.</p>
 *
 * <p>This tool answers the narrow question "is there anything between
 * these two lines that guards or sanitises this variable" so the
 * review can dismiss the finding with evidence instead of a guess.</p>
 *
 * <h2>Parameters</h2>
 * <pre>
 * {
 *   "path":     "src/foo.c",       // required
 *   "function": "main",            // required
 *   "var":      "data",            // required
 *   "from":     10,                // optional; first line of the path
 *   "to":       40                 // optional; last line of the path
 * }
 * </pre>
 *
 * <p>The line range is inclusive. When it is left out, the whole
 * function is scanned.</p>
 */
public final class HasSanitizerOnPathTool implements Tool {

    public static final String ID = "has_sanitizer_on_path";

    /**
     * The simple names this tool treats as a sanitiser or a guard.
     *
     * <p>Deliberately conservative: a name that is not on the list is
     * reported as "nothing found", which is the answer that costs the
     * reviewer one more look rather than a wrong dismissal.</p>
     */
    private static final Set<String> KNOWN_SANITIZERS = Set.of(
            // SQL injection
            "setString", "setObject", "setInt", "setLong", "setNull",
            "setBoolean", "escapeSql", "sanitize",
            // XSS
            "escapeHtml", "escapeHtml4", "escapeXml", "encodeForHtml",
            "sanitizeHtml",
            // Path traversal
            "normalize", "toRealPath", "toAbsolutePath", "getCanonicalPath",
            "isAbsolute",
            // Command injection
            "setCommand", "setExecutable",
            // Generic
            "isValid", "validate", "checkInput", "whitelist", "allowList",
            "escape", "quote");

    @Override public String id() { return ID; }

    @Override
    public String description() {
        return "Report the guards, sanitisers and constant assignments that "
                + "sit between two lines of a function. A tainted value that "
                + "passes through one of them is not the value that reaches "
                + "the sink, so a finding that claims otherwise may be a "
                + "false positive. An empty list means nothing was found "
                + "on the path.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "HasSanitizerOnPathArguments");

        JsonObject props = new JsonObject();
        JsonObject path = new JsonObject();
        path.addProperty("type", "string");
        path.addProperty("description", "Path to the .c / .cpp source. Required.");
        props.add("path", path);

        JsonObject fn = new JsonObject();
        fn.addProperty("type", "string");
        fn.addProperty("description", "Function name (case sensitive). Required.");
        props.add("function", fn);

        JsonObject var = new JsonObject();
        var.addProperty("type", "string");
        var.addProperty("description", "The tainted variable to track. Required.");
        props.add("var", var);

        JsonObject from = new JsonObject();
        from.addProperty("type", "integer");
        from.addProperty("description",
                "First line of the path to check (1-based, inclusive). "
                        + "Optional; the whole function is scanned without it.");
        props.add("from", from);

        JsonObject to = new JsonObject();
        to.addProperty("type", "integer");
        to.addProperty("description",
                "Last line of the path to check (1-based, inclusive). "
                        + "Optional; the whole function is scanned without it.");
        props.add("to", to);

        schema.add("properties", props);
        JsonArray required = new JsonArray();
        required.add("path");
        required.add("function");
        required.add("var");
        schema.add("required", required);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        Objects.requireNonNull(args, "args");

        String pathStr;
        String fnName;
        String var;
        try {
            pathStr = args.get("path").getAsString();
            fnName  = args.get("function").getAsString();
            var     = args.get("var").getAsString();
        } catch (RuntimeException e) {
            throw ToolException.invalidArgs(ID,
                    "path/function/var required: " + e.getMessage());
        }
        if (var.isBlank()) {
            throw ToolException.invalidArgs(ID, "var must not be empty");
        }
        int from = args.has("from") && !args.get("from").isJsonNull()
                ? args.get("from").getAsInt() : Integer.MIN_VALUE;
        int to = args.has("to") && !args.get("to").isJsonNull()
                ? args.get("to").getAsInt() : Integer.MAX_VALUE;

        Path path = Path.of(pathStr);
        if (!Files.exists(path)) {
            throw ToolException.notFound(ID, pathStr);
        }

        TacProgram program = lower(path);
        TacFunction fn = function(program, fnName);
        if (fn == null) {
            throw ToolException.notFound(ID,
                    fnName + " in " + pathStr);
        }
        SourceMap map = program.sourceMap();

        List<String> hits = new ArrayList<>();
        for (TacInstruction ins : instructionsOf(fn)) {
            int line = lineOf(map, ins);
            if (line < 0) continue;
            if (line < from || line > to) continue;

            if (ins instanceof TacInstruction.Branch b
                    && involvesVar(b.condition(), var, fn)) {
                hits.add("L" + line + ": branch on " + var
                        + " (possible guard: " + b.condition() + ")");
            } else if (ins instanceof TacInstruction.Call c
                    && isSanitiser(c)) {
                hits.add("L" + line + ": call " + calleeName(c)
                        + " (known sanitiser)");
            } else if (ins instanceof TacInstruction.Assign a
                    && isVar(a.target(), var)
                    && a.source() instanceof TacOperand.TacConst) {
                hits.add("L" + line + ": " + var + " = "
                        + ((TacOperand.TacConst) a.source()).value()
                        + " (assigned a constant)");
            }
        }

        if (hits.isEmpty()) {
            return ToolResult.of(ID,
                    "(no guard / sanitiser for " + var
                    + " between " + range(from, to) + " in " + fnName + ")");
        }
        StringBuilder sb = new StringBuilder("Found ")
                .append(hits.size())
                .append(" potential guard(s) for ")
                .append(var)
                .append(" between ")
                .append(range(from, to))
                .append(" in ")
                .append(fnName)
                .append(":\n");
        for (String h : hits) sb.append(h).append('\n');
        return ToolResult.of(ID, sb.toString());
    }

    // ------------------------------------------------------------ helpers

    /** The instructions of {@code fn}, in block order. */
    private static List<TacInstruction> instructionsOf(TacFunction fn) {
        List<TacInstruction> out = new ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) {
            out.addAll(b.instructions());
        }
        return out;
    }

    /** The source line of {@code ins}, or -1 when it has none. */
    private static int lineOf(SourceMap map, TacInstruction ins) {
        return map.instructionLocation(ins)
                .map(loc -> loc.startLine())
                .orElse(-1);
    }

    /** The range to report, in a form a reader can act on. */
    private static String range(int from, int to) {
        if (from == Integer.MIN_VALUE && to == Integer.MAX_VALUE) {
            return "the whole function";
        }
        if (from == Integer.MIN_VALUE) return "L1..L" + to;
        if (to == Integer.MAX_VALUE) return "L" + from + "..end";
        return "L" + from + "..L" + to;
    }

    /** True when {@code op} names {@code var}, with or without its SSA version. */
    private static boolean isVar(TacOperand op, String var) {
        if (!(op instanceof TacOperand.TacVar v)) return false;
        return v.name().equals(var) || v.toString().equals(var);
    }

    /**
     * True when the branch condition mentions {@code var}, directly or
     * through one comparison.
     *
     * <p>One hop only: a condition that is the result of a comparison
     * counts when the comparison used the variable. Deeper chains are
     * not followed — a guard that is three assignments away is one the
     * reviewer should read, not one the tool should assert.</p>
     */
    private static boolean involvesVar(TacOperand condition, String var,
                                       TacFunction fn) {
        if (isVar(condition, var)) return true;
        if (!(condition instanceof TacOperand.TacVar v)) return false;
        for (TacInstruction ins : instructionsOf(fn)) {
            if (ins instanceof TacInstruction.BinaryOp b
                    && isVar(b.target(), v.name())
                    && (isVar(b.left(), var) || isVar(b.right(), var))) {
                return true;
            }
        }
        return false;
    }

    /** True when the call goes to a name this tool treats as a sanitiser. */
    private static boolean isSanitiser(TacInstruction.Call c) {
        String name = calleeName(c);
        if (name == null) return false;
        int colon = name.lastIndexOf("::");
        if (colon >= 0) name = name.substring(colon + 2);
        return KNOWN_SANITIZERS.contains(name);
    }

    /** The callee's name, without its SSA version. */
    private static String calleeName(TacInstruction.Call c) {
        TacOperand fn = c.function();
        if (fn instanceof TacOperand.TacConst k) {
            Object v = k.value();
            return v == null ? null : String.valueOf(v);
        }
        if (fn instanceof TacOperand.TacVar v) return v.name();
        return null;
    }

    /** The function named {@code name}, or null. */
    private static TacFunction function(TacProgram program, String name) {
        for (TacFunction fn : program.functions()) {
            if (name.equals(fn.name()) || name.equals(fn.qualifiedName())) {
                return fn;
            }
        }
        return null;
    }

    /** Lower the file to TAC. */
    private static TacProgram lower(Path path) {
        String source;
        try {
            source = Files.readString(path);
        } catch (java.io.IOException e) {
            throw ToolException.notFound(ID, path.toString());
        }
        TacBuilder.setPreserveMemberCallNameForTU(null);
        try {
            return new TacBuilder().build(TacDemo.parse(source, List.of()));
        } finally {
            TacBuilder.setPreserveMemberCallNameForTU(null);
        }
    }
}
