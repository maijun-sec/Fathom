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
package io.github.maijunsec.fathom.agent.tool;

import com.google.gson.JsonObject;

/**
 * Marker interface for tool definitions. Mirrors opencode's
 * {@code Tool.Def} pattern (id + description + parameters schema
 * + execute(args, ctx)).
 *
 * <p>Implementations are typically {@code final} classes / records (see
 * {@code tool.astgrep.AstGrepTool}). They are stateless and safe to share
 * across threads.</p>
 *
 * <p>Argument validation: every tool must parse the {@code args} JSON before
 * reading fields and throw a {@link ToolException} with code {@code "invalid_args"}
 * when the schema is violated.</p>
 *
 * @param <M> Optional metadata type carried on the JSON side channel; not used
 *           at the {@code Tool} layer — typed metadata is emitted via
 *           {@link ToolResult#metadataJson} as a raw {@link JsonObject}.
 */
public interface Tool {

    /** Stable identifier used by the LLM (e.g. {@code "ast_grep"}). */
    String id();

    /** Human-readable description for the LLM's system prompt. */
    String description();

    /**
     * JSON Schema for the tool's input arguments. Returned verbatim to the LLM
     * as part of the tool declaration.
     */
    JsonObject parametersSchema();

    /**
     * Execute the tool with (already JSON-parsed) arguments.
     *
     * @throws ToolException On validation errors, missing resources, or any internal failure
     */
    ToolResult execute(JsonObject args, ToolContext ctx);
}
