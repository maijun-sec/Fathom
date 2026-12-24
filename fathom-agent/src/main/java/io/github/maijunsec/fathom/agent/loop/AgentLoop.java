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

import io.github.maijunsec.fathom.agent.message.LlmResponse;
import io.github.maijunsec.fathom.agent.message.Message;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolRegistry;
import io.github.maijunsec.fathom.agent.tool.ToolResult;

import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Opencode-style triage loop. Mirrors
 * {@code SessionPrompt.run}: a {@code while-step<maxSteps} loop
 * that drives the LLM, dispatches tool calls, and re-feeds results
 * until the LLM returns a terminal {@code finishReason}.
 *
 * <p>Termination conditions (checked after each LLM call):</p>
 * <ol>
 *   <li>{@code finishReason} is not {@code "tool_calls"} (stop /
 *       length / content_filter) — DONE.</li>
 *   <li>{@code step == maxSteps} without a terminal finish —
 *       ABORT with {@code "max_steps_exceeded"}.</li>
 *   <li>A tool call references an unknown tool — the resulting
 *       {@link Message.ToolMessage#isError()} reply is fed back so
 *       the LLM can self-correct.</li>
 * </ol>
 *
 * <p>The class is stateless apart from the supplied
 * {@link ConversationContext}; safe to reuse across runs by
 * passing a fresh context per run.</p>
 */
public final class AgentLoop {

    private static final Logger LOG = Logger.getLogger(AgentLoop.class.getName());

    /** Result of one run. */
    public record Outcome(String finishReason, Message finalAssistant) {
        public boolean ok() {
            return "stop".equals(finishReason);
        }
    }

    private final AgentConfig config;
    private final ToolRegistry tools;

    public AgentLoop(AgentConfig config, ToolRegistry tools) {
        this.config = Objects.requireNonNull(config, "config");
        this.tools = Objects.requireNonNull(tools, "tools");
    }

    /**
     * Run the loop until a terminal finish reason or the step cap
     * is reached.
     *
     * @param ctx          mutable conversation state
     * @param chatFn       function that calls the LLM (kept as a
     *                     {@link ChatFn} to enable test-time
     *                     double-replay without a real network)
     */
    public Outcome run(ConversationContext ctx, ChatFn chatFn) {
        Objects.requireNonNull(ctx, "ctx");
        Objects.requireNonNull(chatFn, "chatFn");

        for (int step = 0; step < config.maxSteps(); step++) {
            // 1. Call the LLM.
            LlmResponse resp;
            try {
                resp = chatFn.chat(ctx.messages());
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "LLM call failed at step " + step, e);
                // Surface as a synthetic assistant message so callers
                // can still see what happened.
                Message err = Message.AssistantMessage.text(
                        "[LLM error at step " + step + "] " + e.getMessage());
                ctx.append(err);
                return new Outcome("error", err);
            }

            // 2. Persist the assistant turn.
            Message.AssistantMessage assistant = new Message.AssistantMessage(
                    resp.content(),
                    resp.toolCalls(),
                    resp.finishReason());
            ctx.append(assistant);

            // 3. If the model did not ask for tool calls, we're done.
            if (assistant.toolCalls().isEmpty()) {
                return new Outcome(assistant.finishReason(), assistant);
            }

            // 4. Otherwise dispatch every tool call, append results.
            for (Message.ToolCall call : assistant.toolCalls()) {
                Message.ToolMessage tm = dispatchToolCall(ctx, call);
                ctx.append(tm);
            }

            // 5. Loop — re-feed the tool results.
        }

        // Step cap exceeded.
        Message stuck = Message.AssistantMessage.text(
                "[max_steps_exceeded after " + config.maxSteps() + " rounds]");
        ctx.append(stuck);
        return new Outcome("max_steps_exceeded", stuck);
    }

    /**
     * Single tool-call dispatch. Wraps the tool in a try/catch
     * so that {@link ToolException} becomes an error tool message
     * rather than terminating the loop.
     */
    private Message.ToolMessage dispatchToolCall(ConversationContext ctx,
                                                 Message.ToolCall call) {
        try {
            var tool = tools.require(call.name());

            // Parse arguments (must be a JSON object).
            com.google.gson.JsonObject args = com.google.gson.JsonParser
                    .parseString(call.argsRaw())
                    .getAsJsonObject();

            ToolContext tctx = new ToolContext(
                    ctx.sessionId(),
                    /* messageId */ String.valueOf(System.nanoTime()),
                    config.agentName(),
                    call.id(),
                    tool.id(),
                    (title, metadata) -> {
                        // Tool metadata is currently absorbed; the
                        // TUI / CLI consumers may subscribe by
                        // overriding the sink at the call site.
                    });

            ToolResult result = tool.execute(args, tctx);
            return Message.ToolMessage.ok(call.id(), tool.id(), result.output());
        } catch (ToolException te) {
            LOG.log(Level.WARNING, "tool '" + call.name() + "' failed", te);
            return Message.ToolMessage.err(call.id(), call.name(), te.getMessage());
        } catch (RuntimeException re) {
            LOG.log(Level.SEVERE, "tool '" + call.name() + "' crashed", re);
            return Message.ToolMessage.err(call.id(), call.name(),
                    "internal error: " + re.getMessage());
        }
    }

    /** Functional shape of an LLM call — decouples loop from network code. */
    @FunctionalInterface
    public interface ChatFn {
        LlmResponse chat(java.util.List<Message> transcript);
    }
}
