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

import java.time.Duration;
import java.util.Objects;

/**
 * Configuration knobs for {@link AgentLoop}.
 *
 * <p>Mirrors opencode's {@code AgentConfig} (subset kept minimal
 * for the triage use case).</p>
 *
 * <ul>
 *   <li>{@code model}          — provider-side model id (e.g., {@code "gpt-4o-mini"}).</li>
 *   <li>{@code temperature}    — sampling temperature (0 = deterministic).</li>
 *   <li>{@code maxSteps}       — safety cap on LLM round-trips before
 *       the loop aborts with {@code "max_steps_exceeded"}.</li>
 *   <li>{@code requestTimeout} — HTTP timeout for one LLM request.</li>
 *   <li>{@code agentName}      — name reported back via {@code ToolContext}.</li>
 * </ul>
 */
public record AgentConfig(
        String model,
        double temperature,
        int maxSteps,
        Duration requestTimeout,
        String agentName) {

    public AgentConfig {
        Objects.requireNonNull(model, "model");
        if (Double.isNaN(temperature)) {
            throw new IllegalArgumentException("temperature must be a number");
        }
        if (maxSteps < 1) {
            throw new IllegalArgumentException("maxSteps must be >= 1");
        }
        Objects.requireNonNull(requestTimeout, "requestTimeout");
        if (requestTimeout.isNegative() || requestTimeout.isZero()) {
            throw new IllegalArgumentException("requestTimeout must be positive");
        }
        if (agentName == null || agentName.isBlank()) {
            agentName = "triage";
        }
    }

    /** Sensible defaults for the triager. */
    public static AgentConfig defaults(String model) {
        return new AgentConfig(
                Objects.requireNonNull(model, "model"),
                0.0,
                12,
                Duration.ofSeconds(60),
                "triage");
    }

    public AgentConfig withTemperature(double t) {
        return new AgentConfig(model, t, maxSteps, requestTimeout, agentName);
    }

    public AgentConfig withMaxSteps(int n) {
        return new AgentConfig(model, temperature, n, requestTimeout, agentName);
    }
}
