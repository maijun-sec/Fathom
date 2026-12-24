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
package io.github.maijunsec.fathom.agent.llm;

import io.github.maijunsec.fathom.agent.message.LlmResponse;
import io.github.maijunsec.fathom.agent.message.Message;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic LLM stand-in for tests and offline development.
 *
 * <p>Replies are produced by a programmable {@link Function} that
 * receives the current transcript and returns the next assistant
 * turn. Useful for:</p>
 *
 * <ul>
 *   <li>Unit-testing {@code AgentLoop} without spinning up an LLM.</li>
 *   <li>Recording a deterministic golden transcript for CI.</li>
 *   <li>Running the loop against canned scenarios where the agent
 *       must call {@code ast_grep} and then {@code confirm_verdict}.</li>
 * </ul>
 */
public final class NoopLlmClient implements LlmClient {

    private final List<Function<List<Message>, LlmResponse>> scripted;
    private final List<LlmResponse> recorded = new ArrayList<>();
    private int cursor = 0;

    public NoopLlmClient(List<Function<List<Message>, LlmResponse>> scripted) {
        this.scripted = List.copyOf(Objects.requireNonNull(scripted, "scripted"));
    }

    /** Convenience: single-shot canned reply. */
    public static NoopLlmClient of(String content) {
        return new NoopLlmClient(List.of(t -> LlmResponse.text(content)));
    }

    @Override
    public LlmResponse chat(
            List<Message> messages,
            List<Map<String, Object>> tools,
            String model,
            double temperature) {
        Objects.requireNonNull(messages, "messages");
        if (cursor >= scripted.size()) {
            // Reuse the last script forever — last assistant text.
            LlmResponse r = scripted.get(scripted.size() - 1).apply(messages);
            recorded.add(r);
            return r;
        }
        LlmResponse r = scripted.get(cursor++).apply(messages);
        recorded.add(r);
        return r;
    }

    /** Cached history of every LLM call. Useful in assertions. */
    public List<LlmResponse> recorded() {
        return List.copyOf(recorded);
    }

    /**
     * Convenience builder: script a sequence where the model emits a
     * single function call by {@code name} with {@code argsJson}.
     */
    public static Function<List<Message>, LlmResponse> emitToolCall(
            String toolName, String argsJson) {
        return t -> new LlmResponse(
                "",
                List.of(new Message.ToolCall("call_" + System.nanoTime(),
                        toolName, argsJson)),
                "tool_calls");
    }

    /** Convenience: emit a {@code confirm_verdict} tool call with the given JSON. */
    public static Function<List<Message>, LlmResponse> emitVerdict(
            String verdictJson) {
        return emitToolCall("confirm_verdict", verdictJson);
    }

    /**
     * Convenience: emit an {@code ast_grep} call with {@code pattern}.
     * Useful in golden replays.
     */
    public static Function<List<Message>, LlmResponse> emitAstGrep(
            String pattern, String language) {
        String args = "{"
                + "\"pattern\":\"" + escape(pattern) + "\","
                + "\"language\":\"" + escape(language) + "\""
                + "}";
        return emitToolCall("ast_grep", args);
    }

    private static final Pattern JSON_ESCAPE = Pattern.compile("[\\\"\\n\\r\\t\\\\]");
    private static String escape(String s) {
        Matcher m = JSON_ESCAPE.matcher(Objects.requireNonNull(s));
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            char c = m.group().charAt(0);
            switch (c) {
                case '"'  -> m.appendReplacement(sb, "\\\\\\\"");
                case '\\' -> m.appendReplacement(sb, "\\\\\\\\");
                case '\n' -> m.appendReplacement(sb, "\\\\n");
                case '\r' -> m.appendReplacement(sb, "\\\\r");
                case '\t' -> m.appendReplacement(sb, "\\\\t");
                default -> m.appendReplacement(sb, String.valueOf(c));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }
}
