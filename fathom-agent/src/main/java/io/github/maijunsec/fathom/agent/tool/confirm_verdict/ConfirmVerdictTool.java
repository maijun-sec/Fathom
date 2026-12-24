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
package io.github.maijunsec.fathom.agent.tool.confirm_verdict;

import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;

import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The "final answer" tool. Calling this terminates the agent loop:
 * the loop sees a {@code ToolMessage} whose name is
 * {@code "confirm_verdict"} and treats it as a sentinel.
 *
 * <h2>Parameters</h2>
 * <pre>
 * {
 *   "verdict":   "CONFIRMED" | "FALSE_POSITIVE" | "NEEDS_MORE_INFO" | "UNREACHABLE",
 *   "confidence": 0.0,
 *   "reasoning":  "...",
 *   "evidence":   ["..."]
 * }
 * </pre>
 *
 * <p>The canonical values live in {@code triage.Verdict}. The
 * captured verdict is read via {@link #consume()}.</p>
 */
public final class ConfirmVerdictTool implements Tool {

    public static final String ID = "confirm_verdict";

    private static final List<String> ALLOWED = List.of(
            "CONFIRMED", "FALSE_POSITIVE", "NEEDS_MORE_INFO", "UNREACHABLE");

    private final AtomicReference<JsonObject> captured = new AtomicReference<>();

    /** Read (and clear) the verdict captured the last time
     *  the tool was invoked. Returns {@code null} if none. */
    public JsonObject consume() {
        return captured.getAndSet(null);
    }

    @Override public String id() { return ID; }

    @Override
    public String description() {
        return "Submit the FINAL triage verdict for the current finding. "
                + "Allowed verdicts: CONFIRMED, FALSE_POSITIVE, NEEDS_MORE_INFO, UNREACHABLE. "
                + "Calling this terminates the agent loop.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "ConfirmVerdictArguments");

        JsonObject props = new JsonObject();
        JsonObject verdict = new JsonObject();
        verdict.addProperty("type", "string");
        verdict.addProperty("description",
                "One of " + ALLOWED + ".");
        props.add("verdict", verdict);

        JsonObject conf = new JsonObject();
        conf.addProperty("type", "number");
        conf.addProperty("description", "Model confidence 0.0 – 1.0.");
        props.add("confidence", conf);

        JsonObject reasoning = new JsonObject();
        reasoning.addProperty("type", "string");
        reasoning.addProperty("description", "Free-text explanation.");
        props.add("reasoning", reasoning);

        JsonObject evidence = new JsonObject();
        evidence.addProperty("type", "array");
        evidence.addProperty("description", "Array of strings (matches, snippets).");
        props.add("evidence", evidence);

        schema.add("properties", props);
        com.google.gson.JsonArray required = new com.google.gson.JsonArray();
        required.add("verdict");
        required.add("reasoning");
        schema.add("required", required);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        Objects.requireNonNull(args, "args");
        if (!args.has("verdict") || args.get("verdict").isJsonNull()) {
            throw ToolException.invalidArgs(ID, "verdict is required");
        }
        String verdict = args.get("verdict").getAsString();
        if (!ALLOWED.contains(verdict)) {
            throw ToolException.invalidArgs(ID,
                    "verdict: expected one of " + ALLOWED + ", got '" + verdict + "'");
        }
        if (!args.has("reasoning") || args.get("reasoning").isJsonNull()) {
            throw ToolException.invalidArgs(ID, "reasoning is required");
        }
        double conf = args.has("confidence") && !args.get("confidence").isJsonNull()
                ? clamp(args.get("confidence").getAsDouble()) : 0.5;

        JsonObject stored = new JsonObject();
        stored.addProperty("verdict",    verdict);
        stored.addProperty("confidence", conf);
        stored.addProperty("reasoning",  args.get("reasoning").getAsString());
        if (args.has("evidence") && args.get("evidence").isJsonArray()) {
            stored.add("evidence", args.get("evidence"));
        } else {
            stored.add("evidence", new com.google.gson.JsonArray());
        }
        captured.set(stored);

        // Sentinel: the loop should break on the next check.
        String body = "VERDICT_CAPTURED verdict=" + verdict
                + " confidence=" + conf + "\n"
                + args.get("reasoning").getAsString();
        JsonObject meta = new JsonObject();
        meta.addProperty("verdict",    verdict);
        meta.addProperty("confidence", conf);
        return ToolResult.of("confirm_verdict: " + verdict, body, meta);
    }

    private static double clamp(double c) {
        if (Double.isNaN(c)) return 0.5;
        if (c < 0.0)         return 0.0;
        if (c > 1.0)         return 1.0;
        return c;
    }
}
