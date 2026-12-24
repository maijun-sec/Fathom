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

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Conversation message exchanged with the LLM. Sealed so the agent
 * loop can pattern-match on subtype. Mirrors opencode's
 * {@code MessageV2} (system / user / assistant / tool).
 *
 * <p>Every message has a {@code role} discriminator that maps onto
 * the OpenAI Chat Completions {@code role} field ({@code system},
 * {@code user}, {@code assistant}, {@code tool}).</p>
 *
 * <p>The agent loop preserves ordering by storing messages in a
 * {@code ConversationContext} (see {@code loop.ConversationContext}).</p>
 */
public sealed interface Message
        permits Message.SystemMessage,
                Message.UserMessage,
                Message.AssistantMessage,
                Message.ToolMessage {

    /** Role discriminator. */
    String role();

    /** Plain-text body (or tool-result text). Never {@code null}. */
    String content();

    // ─────────────────────────────── variants ───────────────────────────────

    /**
     * System instruction rendered once at the start of every LLM
     * call. May include provider-specific rules, tool roster,
     * format constraints, etc.
     */
    record SystemMessage(String content) implements Message {
        public SystemMessage {
            Objects.requireNonNull(content, "content");
        }
        @Override public String role() { return "system"; }
    }

    /**
     * User message. In the triage CLI this carries the Finding
     * under review plus a verdict-format hint.
     */
    record UserMessage(String content) implements Message {
        public UserMessage {
            Objects.requireNonNull(content, "content");
        }
        @Override public String role() { return "user"; }
    }

    /**
     * Assistant reply. Zero or more tool calls may be attached; the
     * agent loop runs the tools, appends their {@link ToolMessage}s,
     * and re-invokes the LLM until {@code finishReason} is not
     * {@code "tool_calls"}.
     */
    record AssistantMessage(
            String content,
            List<ToolCall> toolCalls,
            String finishReason) implements Message {

        public AssistantMessage {
            Objects.requireNonNull(content, "content");
            if (toolCalls == null) toolCalls = List.of();
            else                  toolCalls = List.copyOf(toolCalls);
            if (finishReason == null) finishReason = "stop";
        }
        @Override public String role() { return "assistant"; }

        public static AssistantMessage text(String content) {
            return new AssistantMessage(content, List.of(), "stop");
        }
    }

    /**
     * Tool execution result, addressed by {@code toolCallId} so the
     * LLM can correlate the result with the {@link AssistantMessage}'s
     * pending tool calls.
     */
    record ToolMessage(
            String toolCallId,
            String name,
            String content,
            boolean isError) implements Message {

        public ToolMessage {
            Objects.requireNonNull(toolCallId, "toolCallId");
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(content, "content");
        }

        @Override public String role() { return "tool"; }

        /** Successful tool result. */
        public static ToolMessage ok(String toolCallId, String name, String content) {
            return new ToolMessage(toolCallId, name, content, false);
        }

        /** Failed tool result — content carries the error message. */
        public static ToolMessage err(String toolCallId, String name, String error) {
            return new ToolMessage(toolCallId, name, error, true);
        }
    }

    // ─────────────────────────────── wire DTOs ──────────────────────────────

    /**
     * A single tool invocation emitted by the assistant. Mirrors
     * opencode's {@code ToolCallPart}.
     *
     * @param id      stable identifier the model assigned to this call
     * @param name    tool name (registered in the {@code ToolRegistry})
     * @param argsRaw pre-decoded JSON object string — the {@code execute}
     *                method on the tool consumes this verbatim
     */
    record ToolCall(String id, String name, String argsRaw) {
        public ToolCall {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(argsRaw, "argsRaw");
        }
    }

    /**
     * Marker helpers used by the loop when constructing streaming
     * responses. Currently empty — the loop only passes complete
     * {@link AssistantMessage}s to the LLM, but this exists so
     * callers can attach partial state if they implement streaming.
     */
    interface Visitor {
        default void visit(SystemMessage   m) {}
        default void visit(UserMessage     m) {}
        default void visit(AssistantMessage m) {}
        default void visit(ToolMessage     m) {}
    }

    /** Convenience: dispatch on subtype. */
    default void accept(Visitor v) {
        if (this instanceof SystemMessage m)         v.visit(m);
        else if (this instanceof UserMessage m)      v.visit(m);
        else if (this instanceof AssistantMessage m) v.visit(m);
        else if (this instanceof ToolMessage m)      v.visit(m);
    }

    /**
     * Convert this message list into an OpenAI-compatible request.
     * The JSON shape is exactly what {@code OpenAiCompatibleClient}
     * expects on the wire.
     */
    static List<Map<String, Object>> toWire(List<Message> messages) {
        Objects.requireNonNull(messages, "messages");
        List<Map<String, Object>> out = new java.util.ArrayList<>(messages.size());
        for (Message msg : messages) {
            Map<String, Object> e = new java.util.LinkedHashMap<>();
            e.put("role", msg.role());
            e.put("content", msg.content());
            if (msg instanceof AssistantMessage a && !a.toolCalls().isEmpty()) {
                List<Map<String, Object>> calls = new java.util.ArrayList<>();
                for (ToolCall tc : a.toolCalls()) {
                    Map<String, Object> call = new java.util.LinkedHashMap<>();
                    call.put("id", tc.id());
                    call.put("type", "function");
                    Map<String, Object> fn = new java.util.LinkedHashMap<>();
                    fn.put("name", tc.name());
                    fn.put("arguments", tc.argsRaw());
                    call.put("function", fn);
                    calls.add(call);
                }
                e.put("tool_calls", calls);
            }
            if (msg instanceof ToolMessage t) {
                e.put("tool_call_id", t.toolCallId());
                e.put("name", t.name());
            }
            out.add(e);
        }
        return out;
    }
}
