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
package io.github.maijunsec.fathom.agent.tool.read;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Read a single source file and return its (possibly truncated) contents.
 * Mirrors opencode's {@code read} tool but kept simple: no offset / length
 * knob (the agent can chunk via {@code grep} + {@code ast_grep}).
 *
 * <h2>Arguments</h2>
 * <pre>
 * { "path": "src/foo.c", "maxBytes": 32768 }
 * </pre>
 *
 * <p>Default {@code maxBytes} is 16 KB; hard cap is 1 MB.</p>
 */
public final class ReadFileTool implements Tool {

    public static final String ID = "read_file";

    private static final int DEFAULT_MAX_BYTES = 16 * 1024;
    private static final int HARD_MAX_BYTES    = 1024 * 1024;

    @Override public String id() { return ID; }

    @Override
    public String description() {
        return "Read up to maxBytes of a UTF-8 source file and return it as text. "
                + "Use for context around ast-grep hits or to inspect a function body.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "ReadFileArguments");

        JsonObject props = new JsonObject();
        JsonObject path = new JsonObject();
        path.addProperty("type", "string");
        path.addProperty("description", "Absolute or agent-relative path. Required.");
        props.add("path", path);

        JsonObject maxBytes = new JsonObject();
        maxBytes.addProperty("type", "integer");
        maxBytes.addProperty("description",
                "Max bytes to return. Default " + DEFAULT_MAX_BYTES + ", cap " + HARD_MAX_BYTES + ".");
        props.add("maxBytes", maxBytes);

        schema.add("properties", props);
        JsonArray required = new JsonArray();
        required.add("path");
        schema.add("required", required);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        Objects.requireNonNull(args, "args");
        String pathStr;
        try {
            pathStr = args.get("path").getAsString();
        } catch (RuntimeException e) {
            throw ToolException.invalidArgs(ID, "path: " + e.getMessage());
        }
        Path path = Path.of(pathStr);
        if (!Files.exists(path)) {
            throw ToolException.notFound(ID, pathStr);
        }
        if (!Files.isRegularFile(path)) {
            throw ToolException.invalidArgs(ID, "not a regular file: " + pathStr);
        }
        int maxBytes = clamp(args.has("maxBytes") && !args.get("maxBytes").isJsonNull()
                ? args.get("maxBytes").getAsInt() : DEFAULT_MAX_BYTES);

        String content;
        try {
            byte[] bytes = Files.readAllBytes(path);
            int len = Math.min(bytes.length, maxBytes);
            content = new String(bytes, 0, len, StandardCharsets.UTF_8);
        } catch (IOException ioe) {
            throw ToolException.notFound(ID, pathStr + " (" + ioe.getMessage() + ")");
        }

        JsonObject meta = new JsonObject();
        meta.addProperty("path",     pathStr);
        meta.addProperty("bytes",    content.getBytes(StandardCharsets.UTF_8).length);
        meta.addProperty("truncated", content.length() >= maxBytes);

        String marker = meta.get("truncated").getAsBoolean()
                ? "\n\n[... truncated at " + maxBytes + " bytes ...]"
                : "";
        return ToolResult.of("read_file: " + pathStr, content + marker, meta);
    }

    private static int clamp(int n) {
        if (n <= 0)             return DEFAULT_MAX_BYTES;
        if (n > HARD_MAX_BYTES) return HARD_MAX_BYTES;
        return n;
    }
}
