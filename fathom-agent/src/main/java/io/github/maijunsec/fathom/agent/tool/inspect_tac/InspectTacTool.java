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
package io.github.maijunsec.fathom.agent.tool.inspect_tac;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Inspects the TAC IR for a function — useful when the
 * {@link Finding#atInstruction()} is non-null but the agent wants
 * to understand the surrounding def-use chain or the basic-block
 * succession.
 *
 * <h2>Parameters</h2>
 * <pre>
 * {
 *   "path":     "src/foo.c",       // required
 *   "function": "main",            // required
 *   "blockLabel": "entry",         // optional; dump this block only
 *   "limit":    200                // optional; max instructions per dump
 * }
 * </pre>
 *
 * <p>The tool reparses &amp; lowers to TAC on every call. For the
 * triage use case that is acceptable (one extra parse + 1 TAC
 * build per verification call). For batch use, callers should
 * keep a parsed program around and reuse it.</p>
 */
public final class InspectTacTool implements Tool {

    public static final String ID = "inspect_tac";

    private static final int DEFAULT_LIMIT = 200;
    private static final int HARD_LIMIT    = 5_000;

    @Override public String id() { return ID; }

    @Override
    public String description() {
        return "Lower a C/C++ source file to TAC IR and dump a function's basic "
                + "blocks as text. Useful when verifying findings whose "
                + "atInstruction is non-null.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "InspectTacArguments");

        JsonObject props = new JsonObject();
        JsonObject path = new JsonObject();
        path.addProperty("type", "string");
        path.addProperty("description", "Path to .c / .cpp / .h source. Required.");
        props.add("path", path);

        JsonObject fn = new JsonObject();
        fn.addProperty("type", "string");
        fn.addProperty("description", "Function name to dump (case sensitive). Required.");
        props.add("function", fn);

        JsonObject block = new JsonObject();
        block.addProperty("type", "string");
        block.addProperty("description",
                "Optional basic-block label to dump (omitting prints all blocks).");
        props.add("blockLabel", block);

        JsonObject lim = new JsonObject();
        lim.addProperty("type", "integer");
        lim.addProperty("description",
                "Max instructions to emit. Default " + DEFAULT_LIMIT + ", cap " + HARD_LIMIT + ".");
        props.add("limit", lim);

        schema.add("properties", props);
        JsonArray required = new JsonArray();
        required.add("path");
        required.add("function");
        schema.add("required", required);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        Objects.requireNonNull(args, "args");

        String pathStr, fnName;
        try {
            pathStr = args.get("path").getAsString();
            fnName  = args.get("function").getAsString();
        } catch (RuntimeException e) {
            throw ToolException.invalidArgs(ID,
                    "path/function required: " + e.getMessage());
        }
        Path path = Path.of(pathStr);
        if (!Files.exists(path)) {
            throw ToolException.notFound(ID, pathStr);
        }

        String blockLabel = args.has("blockLabel") && !args.get("blockLabel").isJsonNull()
                ? args.get("blockLabel").getAsString() : null;
        int limit = args.has("limit") && !args.get("limit").isJsonNull()
                ? clamp(args.get("limit").getAsInt())
                : DEFAULT_LIMIT;

        String src;
        try {
            src = Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException ioe) {
            throw ToolException.notFound(ID,
                    pathStr + " (" + ioe.getMessage() + ")");
        }
        IASTTranslationUnit tu = TacDemo.parse(src);
        TacProgram program = new TacBuilder().build(tu);

        TacFunction function = program.functions().stream()
                .filter(f -> f.name().equals(fnName))
                .findFirst()
                .orElse(null);
        if (function == null) {
            throw ToolException.notFound(ID, "function '" + fnName + "'");
        }

        StringBuilder sb = new StringBuilder();
        sb.append("function=").append(function.name()).append('\n');
        sb.append("blocks=").append(function.blockCount()).append('\n');
        int emitted = 0;
        for (TacBasicBlock block : function.blocks()) {
            if (blockLabel != null && !block.label().equals(blockLabel)) continue;
            sb.append("block ").append(block.label()).append(":\n");
            for (TacInstruction ins : block.instructions()) {
                if (emitted >= limit) {
                    sb.append("  ... [truncated]\n");
                    break;
                }
                sb.append("  ").append(stringify(ins)).append('\n');
                emitted++;
            }
            for (String succ : block.successors()) {
                sb.append("  -> ").append(succ).append('\n');
            }
        }

        JsonObject meta = new JsonObject();
        meta.addProperty("path",        pathStr);
        meta.addProperty("function",    function.name());
        meta.addProperty("blockCount",  function.blockCount());
        meta.addProperty("instructionCount", function.blocks().stream()
                .mapToInt(b -> b.instructions().size()).sum());
        return ToolResult.of("inspect_tac: " + fnName, sb.toString(), meta);
    }

    private static int clamp(int n) {
        if (n <= 0)             return DEFAULT_LIMIT;
        if (n > HARD_LIMIT)     return HARD_LIMIT;
        return n;
    }

    private static String stringify(TacInstruction ins) {
        String name = ins.getClass().getSimpleName();
        // The IR is a sealed hierarchy — every variant's toString is
        // close enough for triage context.
        return name + " " + ins.toString();
    }
}
