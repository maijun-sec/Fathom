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
package io.github.maijunsec.fathom.agent.loop;

import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.agent.llm.NoopLlmClient;
import io.github.maijunsec.fathom.agent.message.LlmResponse;
import io.github.maijunsec.fathom.agent.message.Message;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolRegistry;
import io.github.maijunsec.fathom.agent.tool.ToolResult;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Drives {@link AgentLoop} with a scripted {@link NoopLlmClient}
 * to confirm termination semantics, tool dispatch, and error paths.
 */
class AgentLoopTest {

    @Test
    void terminatesOnStopFinishReason() {
        ConversationContext ctx = new ConversationContext();
        ctx.append(new Message.SystemMessage("you are an agent"));
        ctx.append(new Message.UserMessage("look at finding X"));

        NoopLlmClient llm = new NoopLlmClient(List.of(
                transcript -> LlmResponse.text("safe")));
        AgentConfig cfg = AgentConfig.defaults("test-model");
        AgentLoop loop = new AgentLoop(cfg, ToolRegistry.builder().build());

        AgentLoop.Outcome out = loop.run(ctx, transcript -> llm.chat(transcript, List.of(), "test-model", 0.0));
        assertEquals("stop", out.finishReason());
        assertTrue(out.ok());
        // Last message is the assistant "safe".
        assertEquals("safe", ctx.last().content());
    }

    @Test
    void dispatchesToolCallAndRetriesUntilStop() {
        Tool echo = new Tool() {
            @Override public String id() { return "echo"; }
            @Override public String description() { return "echoes args"; }
            @Override public JsonObject parametersSchema() {
                JsonObject s = new JsonObject();
                s.addProperty("type", "object");
                JsonObject props = new JsonObject();
                JsonObject v = new JsonObject();
                v.addProperty("type", "string");
                props.add("value", v);
                s.add("properties", props);
                return s;
            }
            @Override public ToolResult execute(JsonObject args, ToolContext ctx) {
                return ToolResult.of("echo", args.get("value").getAsString());
            }
        };
        ToolRegistry tools = ToolRegistry.builder().add(echo).build();

        NoopLlmClient llm = new NoopLlmClient(List.of(
                transcript -> new LlmResponse(
                        "",
                        List.of(new Message.ToolCall("call_1", "echo", "{\"value\":\"hi\"}")),
                        "tool_calls"),
                transcript -> LlmResponse.text("done")));

        AgentConfig cfg = AgentConfig.defaults("test-model");
        AgentLoop loop = new AgentLoop(cfg, tools);
        ConversationContext ctx = new ConversationContext();
        ctx.append(new Message.SystemMessage("go"));
        ctx.append(new Message.UserMessage("find something"));

        AgentLoop.Outcome out = loop.run(ctx, transcript -> llm.chat(transcript, List.of(), "test-model", 0.0));
        assertEquals("stop", out.finishReason());
        // Transcript: sys, user, assistant(tool_calls), tool(echo), assistant(stop).
        assertEquals(5, ctx.messages().size());
        assertTrue(ctx.messages().get(2) instanceof Message.AssistantMessage);
        assertTrue(ctx.messages().get(3) instanceof Message.ToolMessage);
        Message.ToolMessage tm = (Message.ToolMessage) ctx.messages().get(3);
        assertEquals("call_1", tm.toolCallId());
        assertEquals("echo", tm.name());
        assertEquals("hi", tm.content());
        assertTrue(!tm.isError(), "echo should have succeeded");
        assertTrue(ctx.messages().get(4) instanceof Message.AssistantMessage);
    }

    @Test
    void loopOnUnknownToolReturnsErrorToolMessage() {
        NoopLlmClient llm = new NoopLlmClient(List.of(
                transcript -> new LlmResponse(
                        "",
                        List.of(new Message.ToolCall("call_x", "missing_tool", "{}")),
                        "tool_calls"),
                transcript -> LlmResponse.text("fallback")));

        AgentConfig cfg = AgentConfig.defaults("test-model");
        AgentLoop loop = new AgentLoop(cfg, ToolRegistry.builder().build());
        ConversationContext ctx = new ConversationContext();
        ctx.append(new Message.UserMessage("noop"));

        AgentLoop.Outcome out = loop.run(ctx, messages -> llm.chat(messages, List.of(), "test-model", 0.0));
        assertEquals("stop", out.finishReason());
        // Last tool message in transcript is the error from missing_tool.
        Message.ToolMessage tm = (Message.ToolMessage) ctx.messages().get(2);
        assertEquals("call_x", tm.toolCallId());
        assertTrue(tm.isError());
    }
}
