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

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Validates the OpenAI wire-format conversion
 * ({@link Message#toWire(List)}).
 */
class MessageTest {

    @Test
    void toWireIncludesRoleAndContent() {
        List<Message> messages = List.of(
                new Message.SystemMessage("you are an agent"),
                new Message.UserMessage("look at x"),
                new Message.AssistantMessage("safe", List.of(), "stop"));
        List<Map<String, Object>> wire = Message.toWire(messages);
        assertEquals(3, wire.size());
        assertEquals("system",    wire.get(0).get("role"));
        assertEquals("user",      wire.get(1).get("role"));
        assertEquals("assistant", wire.get(2).get("role"));
        assertEquals("safe",      wire.get(2).get("content"));
    }

    @Test
    void toWireWithToolCallsIncludesToolFields() {
        List<Message> messages = List.of(
                new Message.AssistantMessage(
                        "thinking",
                        List.of(new Message.ToolCall("call_99", "ast_grep",
                                "{\"path\":\"src/foo.c\"}")),
                        "tool_calls"));
        List<Map<String, Object>> wire = Message.toWire(messages);
        assertEquals(1, wire.size());
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> calls = (List<Map<String, Object>>) wire.get(0).get("tool_calls");
        assertEquals(1, calls.size());
        assertEquals("call_99",  calls.get(0).get("id"));
        assertEquals("function", calls.get(0).get("type"));
        @SuppressWarnings("unchecked")
        Map<String, Object> fn = (Map<String, Object>) calls.get(0).get("function");
        assertEquals("ast_grep",          fn.get("name"));
        assertEquals("{\"path\":\"src/foo.c\"}", fn.get("arguments"));
    }

    @Test
    void toWireWithToolMessageIncludesCallId() {
        List<Message> messages = List.of(
                Message.ToolMessage.ok("call_42", "ast_grep", "matches=0"));
        List<Map<String, Object>> wire = Message.toWire(messages);
        assertEquals(1, wire.size());
        assertEquals("tool",      wire.get(0).get("role"));
        assertEquals("call_42",   wire.get(0).get("tool_call_id"));
        assertEquals("ast_grep",  wire.get(0).get("name"));
        assertTrue(wire.get(0).containsKey("content"));
    }
}
