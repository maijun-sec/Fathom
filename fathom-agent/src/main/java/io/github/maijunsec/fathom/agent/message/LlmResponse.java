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
package io.github.maijunsec.fathom.agent.message;

import com.google.gson.JsonObject;

import java.util.List;
import java.util.Objects;

/**
 * Completion returned by {@code LlmClient.chat}. Wraps the raw
 * assistant message plus the provider-supplied finish reason.
 *
 * <p>Wire-side finish reasons we care about (OpenAI vocabulary):</p>
 * <ul>
 *   <li>{@code "stop"} — the model is done, no more tool calls.</li>
 *   <li>{@code "tool_calls"} — the model emitted one or more
 *       {@link Message.ToolCall}s; the loop must dispatch them.</li>
 *   <li>{@code "length"} — output hit {@code max_tokens}; partial.</li>
 *   <li>{@code "content_filter"} — provider blocked the response.</li>
 * </ul>
 */
public record LlmResponse(
        String content,
        List<Message.ToolCall> toolCalls,
        String finishReason) {

    public LlmResponse {
        Objects.requireNonNull(content, "content");
        if (toolCalls == null) toolCalls = List.of();
        else                  toolCalls = List.copyOf(toolCalls);
        if (finishReason == null || finishReason.isBlank()) {
            finishReason = "stop";
        }
    }

    /** Plain-text reply, no tool calls. */
    public static LlmResponse text(String content) {
        return new LlmResponse(content, List.of(), "stop");
    }

    /** Convenience: serialise {@code rawArgsJson} as a JSON object string. */
    public static String toArgs(JsonObject args) {
        Objects.requireNonNull(args, "args");
        return args.toString();
    }
}
