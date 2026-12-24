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
package io.github.maijunsec.fathom.agent.tool.list_findings;

import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import java.util.List;
import java.util.Objects;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Enumerate the {@link Finding}s currently held by {@link FindingReporter}.
 * Use case: the agent revisits the full queue (e.g. after confirming one
 * finding, picks the next one to triage).
 *
 * <h2>Arguments</h2>
 * <pre>
 * {
 *   "kindRegex": "TAINT_FLOW|MEMORY_LEAK",   // optional
 *   "severity":  "HIGH|CRITICAL",           // optional, pipe-separated
 *   "limit":     50
 * }
 * </pre>
 *
 * <p>This tool reads the reporter held in a {@code ThreadLocal}; that coupling
 * stays implicit in the LLM protocol. Tests install a reporter via
 * {@link #findingsCarrier}.</p>
 */
public final class ListFindingsTool implements Tool {

    public static final String ID = "list_findings";

    private static final int DEFAULT_LIMIT = 50;
    private static final int HARD_LIMIT    = 500;

    /** Carrier that holds the active reporter (one per JVM). */
    private static final ThreadLocal<FindingReporter> CURRENT =
            new ThreadLocal<>();

    /**
     * Install a reporter for this thread so subsequent
     * {@code list_findings} calls can read it. Callers MUST
     * clear it via {@link #clearCarrier()} when done.
     */
    public static void setCarrier(FindingReporter r) {
        CURRENT.set(Objects.requireNonNull(r, "reporter"));
    }

    public static void clearCarrier() {
        CURRENT.remove();
    }

    /** Visible for tests + cross-package callers (e.g. verify_finding). */
    public static FindingReporter findingsCarrier() {
        return CURRENT.get();
    }

    @Override public String id() { return ID; }

    @Override
    public String description() {
        return "List the findings currently held by the FindingReporter. "
                + "Filters: kindRegex, severity. Use 'verify_finding' to fetch "
                + "the full record for one of these by index.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "ListFindingsArguments");

        JsonObject props = new JsonObject();
        JsonObject kindRegex = new JsonObject();
        kindRegex.addProperty("type", "string");
        kindRegex.addProperty("description",
                "Optional regex matched against Finding.Kind.name().");
        props.add("kindRegex", kindRegex);

        JsonObject sev = new JsonObject();
        sev.addProperty("type", "string");
        sev.addProperty("description",
                "Optional pipe-separated severities: INFO|LOW|MEDIUM|HIGH|CRITICAL.");
        props.add("severity", sev);

        JsonObject lim = new JsonObject();
        lim.addProperty("type", "integer");
        lim.addProperty("description",
                "Max findings to return. Default " + DEFAULT_LIMIT + ", cap " + HARD_LIMIT + ".");
        props.add("limit", lim);

        schema.add("properties", props);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        FindingReporter reporter = findingsCarrier();
        if (reporter == null) {
            throw ToolException.internal(ID,
                    new IllegalStateException("no FindingReporter bound to this thread; "
                            + "ListFindingsTool must be called from the same thread that "
                            + "installed the reporter via setCarrier()."));
        }

        Predicate<Finding> filter = buildFilter(args);
        int limit = clamp(args.has("limit") && !args.get("limit").isJsonNull()
                ? args.get("limit").getAsInt() : DEFAULT_LIMIT);

        List<Finding> all = reporter.findings();
        StringBuilder sb = new StringBuilder();
        sb.append("findings total=").append(all.size()).append('\n');
        int kept = 0;
        for (int i = 0; i < all.size(); i++) {
            Finding f = all.get(i);
            if (!filter.test(f)) continue;
            if (kept >= limit) break;
            sb.append('[').append(i).append("] ");
            sb.append(f).append('\n');
            kept++;
        }
        if (kept == 0) sb.append("(no findings match the filter)\n");

        JsonObject meta = new JsonObject();
        meta.addProperty("total",  all.size());
        meta.addProperty("kept",   kept);
        meta.addProperty("limited", kept >= limit);
        return ToolResult.of("list_findings: " + kept + "/" + all.size(),
                sb.toString(), meta);
    }

    private static Predicate<Finding> buildFilter(JsonObject args) {
        Pattern kindRe = null;
        String kindRegex = args.has("kindRegex") && !args.get("kindRegex").isJsonNull()
                ? args.get("kindRegex").getAsString() : null;
        if (kindRegex != null && !kindRegex.isBlank()) {
            kindRe = Pattern.compile(kindRegex);
        }
        Pattern sevRe = null;
        String sev = args.has("severity") && !args.get("severity").isJsonNull()
                ? args.get("severity").getAsString() : null;
        if (sev != null && !sev.isBlank()) {
            // Build a "name1|name2" regex, escaped.
            StringBuilder sb = new StringBuilder("^(?:");
            for (String tok : sev.split("\\|")) {
                String t = tok.trim();
                if (!t.isEmpty()) {
                    if (sb.length() > 4) sb.append('|');
                    sb.append(Pattern.quote(t));
                }
            }
            sb.append(")$");
            sevRe = Pattern.compile(sb.toString());
        }
        final Pattern kFinal = kindRe;
        final Pattern sFinal = sevRe;
        return f -> {
            if (kFinal != null
                    && !kFinal.matcher(f.kind().name()).find()) return false;
            if (sFinal != null
                    && !sFinal.matcher(f.severity().name()).find()) return false;
            return true;
        };
    }

    private static int clamp(int n) {
        if (n <= 0)             return DEFAULT_LIMIT;
        if (n > HARD_LIMIT)     return HARD_LIMIT;
        return n;
    }
}
