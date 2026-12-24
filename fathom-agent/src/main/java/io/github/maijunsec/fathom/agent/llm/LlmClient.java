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

import io.github.maijunsec.fathom.agent.loop.AgentConfig;
import io.github.maijunsec.fathom.agent.message.LlmResponse;
import io.github.maijunsec.fathom.agent.message.Message;

import java.util.List;
import java.util.Map;

/**
 * Pluggable LLM adapter. {@code AgentLoop} only sees this interface; production
 * code uses {@link OpenAiCompatibleClient}, tests use {@link NoopLlmClient}.
 *
 * <p>The {@code tools} parameter mirrors the OpenAI chat completions
 * {@code tools} field: each entry is a
 * {@code {type:"function", function:{name,description,parameters}}}
 * map. Implementations may honor or ignore it; concrete adapters should pass
 * it through verbatim when the provider supports tool calling.</p>
 *
 * <p>Implementations must never block longer than their configured request
 * timeout. The timeout should be exposed via
 * {@link AgentConfig#requestTimeout}.</p>
 */
public interface LlmClient {

    /**
     * Send the conversation history and tool set to the LLM and return the reply.
     *
     * @param messages       Ordered conversation history (system first)
     * @param tools          Tool catalog (may be null)
     * @param model          Provider-side model id (e.g. "gpt-4o-mini")
     * @param temperature    Sampling temperature (0..2)
     * @return               Normalized {@link LlmResponse}
     * @throws LlmException  On network / API failure
     */
    LlmResponse chat(
            List<Message> messages,
            List<Map<String, Object>> tools,
            String model,
            double temperature) throws LlmException;
}
