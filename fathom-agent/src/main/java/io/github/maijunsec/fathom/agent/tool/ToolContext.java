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

import java.util.Objects;

/**
 * Runtime context handed to every {@link Tool#execute} call.
 *
 * <p>Mirrors opencode's {@code Tool.Context}. The Agent loop fills
 * these fields once and reuses them across every invocation in a
 * single conversation.</p>
 *
 * @param sessionId    unique id of the current conversation
 * @param messageId    id of the assistant message that triggered the call
 * @param agent        name of the agent (e.g., {@code "triage"})
 * @param callId       id of the tool call (the LLM-assigned one)
 * @param toolName     name of the tool being executed (registered id)
 */
public record ToolContext(
        String sessionId,
        String messageId,
        String agent,
        String callId,
        String toolName,
        ToolMetadataSink metadataSink) {

    public ToolContext {
        Objects.requireNonNull(sessionId, "sessionId");
        Objects.requireNonNull(messageId,  "messageId");
        Objects.requireNonNull(agent,      "agent");
        Objects.requireNonNull(callId,     "callId");
        Objects.requireNonNull(toolName,   "toolName");
        Objects.requireNonNull(metadataSink, "metadataSink");
    }

    /** Empty metadata sink — discards updates. Used by tests. */
    public static ToolContext of(String sessionId, String callId, String toolName) {
        return new ToolContext(sessionId, "msg-unknown", "triage",
                callId, toolName, (title, meta) -> { /* no-op */ });
    }

    /**
     * Sink for tool-emitted metadata. Tools may publish a short
     * title and a metadata JSON payload; the agent loop records
     * these alongside the {@code ToolMessage}.
     */
    @FunctionalInterface
    public interface ToolMetadataSink {
        void publish(String title, JsonObject metadata);
    }
}
