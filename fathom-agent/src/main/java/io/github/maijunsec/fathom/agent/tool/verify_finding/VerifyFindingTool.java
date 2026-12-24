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
package io.github.maijunsec.fathom.agent.tool.verify_finding;

import com.google.gson.JsonObject;
import io.github.maijunsec.fathom.agent.tool.Tool;
import io.github.maijunsec.fathom.agent.tool.ToolContext;
import io.github.maijunsec.fathom.agent.tool.ToolException;
import io.github.maijunsec.fathom.agent.tool.ToolResult;
import io.github.maijunsec.fathom.agent.tool.list_findings.ListFindingsTool;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Fetches the full record for one {@link Finding} from the active
 * {@link FindingReporter}. Mirrors opencode's read-on-call
 * pattern: the agent passes an index and receives every field.
 *
 * <h2>Parameters</h2>
 * <pre>
 * {
 *   "index": 3,
 *   "findBy": "index" | "ruleId" | "messageRegex",
 *   "value": "...optional for ruleId/messageRegex..."
 * }
 * </pre>
 *
 * <p>When {@code findBy} is {@code "ruleId"} the {@code value} is a
 * literal rule id (must be one of those produced by
 * {@code fathom-reporter}, e.g. {@code "fathom:CWE-415"}). When
 * {@code findBy} is {@code "messageRegex"} the {@code value} is a
 * Java regex tested against {@link Finding#message()}.</p>
 */
public final class VerifyFindingTool implements Tool {

    public static final String ID = "verify_finding";

    private final FindingReporter reporter;

    public VerifyFindingTool(FindingReporter reporter) {
        this.reporter = Objects.requireNonNull(reporter, "reporter");
    }

    /** Helper for callers that already wired the reporter via {@code setCarrier}. */
    public static VerifyFindingTool boundToThread() {
        FindingReporter r = ListFindingsTool.findingsCarrier();
        if (r == null) {
            throw new IllegalStateException(
                    "no FindingReporter bound to this thread; "
                            + "either pass one explicitly or call ListFindingsTool.setCarrier() first.");
        }
        return new VerifyFindingTool(r);
    }

    @Override public String id() { return ID; }

    @Override
    public String description() {
        return "Look up a single finding by its index (from list_findings), by ruleId, "
                + "or by messageRegex. Returns a textual dump of every field — kind, "
                + "severity, message, function, location, counterexample.";
    }

    @Override
    public JsonObject parametersSchema() {
        JsonObject schema = new JsonObject();
        schema.addProperty("type", "object");
        schema.addProperty("title", "VerifyFindingArguments");

        JsonObject props = new JsonObject();
        JsonObject index = new JsonObject();
        index.addProperty("type", "integer");
        index.addProperty("description",
                "Numeric index into the FindingReporter.list() snapshot. "
                        + "Required when findBy='index'.");
        props.add("index", index);

        JsonObject findBy = new JsonObject();
        findBy.addProperty("type", "string");
        findBy.addProperty("description",
                "How to identify the finding: 'index' (default), 'ruleId', 'messageRegex'.");
        props.add("findBy", findBy);

        JsonObject value = new JsonObject();
        value.addProperty("type", "string");
        value.addProperty("description",
                "Required when findBy != 'index'.");
        props.add("value", value);

        schema.add("properties", props);
        return schema;
    }

    @Override
    public ToolResult execute(JsonObject args, ToolContext ctx) {
        Objects.requireNonNull(args, "args");
        String findBy = args.has("findBy") && !args.get("findBy").isJsonNull()
                ? args.get("findBy").getAsString() : "index";

        Finding f = switch (findBy) {
            case "index"        -> lookupIndex(args);
            case "ruleId"       -> lookupRuleId(args);
            case "messageRegex" -> lookupMessageRegex(args);
            default -> throw ToolException.invalidArgs(ID,
                    "findBy: expected index|ruleId|messageRegex, got: " + findBy);
        };
        if (f == null) {
            throw ToolException.notFound(ID, findBy + "/" + valueOf(args));
        }

        JsonObject meta = new JsonObject();
        meta.addProperty("kind",      f.kind().name());
        meta.addProperty("severity",  f.severity().name());
        meta.addProperty("ruleIdHint", ruleIdFromKind(f));
        SourceLocation loc = f.location();
        if (loc != null) {
            meta.addProperty("file", loc.file());
            meta.addProperty("line", loc.startLine());
            meta.addProperty("col",  loc.startColumn());
        }

        return ToolResult.of("verify_finding: " + f.kind().name(),
                renderFinding(f), meta);
    }

    private Finding lookupIndex(JsonObject args) {
        if (!args.has("index") || args.get("index").isJsonNull()) {
            throw ToolException.invalidArgs(ID, "index required");
        }
        int idx = args.get("index").getAsInt();
        List<Finding> all = reporter.findings();
        if (idx < 0 || idx >= all.size()) {
            throw ToolException.notFound(ID, "index=" + idx);
        }
        return all.get(idx);
    }

    private Finding lookupRuleId(JsonObject args) {
        if (!args.has("value") || args.get("value").isJsonNull()) {
            throw ToolException.invalidArgs(ID, "value required for ruleId");
        }
        String rid = args.get("value").getAsString();
        // Rule IDs are fathom:<CWE-or-tag>. We map them back to Finding.Kind.
        String tail = rid.toLowerCase();
        if (tail.contains("cwe-668") || tail.contains("taint"))   return pick(reporter, f -> f.kind().name().equals("TAINT_FLOW"));
        if (tail.contains("cwe-121") || tail.contains("buffer"))  return pick(reporter, f -> f.kind().name().equals("BUFFER_OVERFLOW"));
        if (tail.contains("cwe-401") || tail.contains("leak"))    return pick(reporter, f -> f.kind().name().equals("MEMORY_LEAK"));
        if (tail.contains("cwe-416") || tail.contains("use_after")) return pick(reporter, f -> f.kind().name().equals("USE_AFTER_FREE"));
        if (tail.contains("cwe-415") || tail.contains("double_free")) return pick(reporter, f -> f.kind().name().equals("DOUBLE_FREE"));
        if (tail.contains("cwe-476") || tail.contains("null_deref"))  return pick(reporter, f -> f.kind().name().equals("NULL_DEREFERENCE"));
        if (tail.contains("cwe-457") || tail.contains("uninit"))     return pick(reporter, f -> f.kind().name().equals("UNINITIALISED_READ"));
        if (tail.contains("cwe-190") || tail.contains("int_overflow"))return pick(reporter, f -> f.kind().name().equals("INTEGER_OVERFLOW"));
        if (tail.contains("cwe-369") || tail.contains("divbyzero"))  return pick(reporter, f -> f.kind().name().equals("DIVISION_BY_ZERO"));
        if (tail.contains("suspicious"))                            return pick(reporter, f -> f.kind().name().equals("SUSPICIOUS_PATH"));
        return null;
    }

    private Finding lookupMessageRegex(JsonObject args) {
        if (!args.has("value") || args.get("value").isJsonNull()) {
            throw ToolException.invalidArgs(ID, "value required for messageRegex");
        }
        Pattern p = Pattern.compile(args.get("value").getAsString());
        for (Finding f : reporter.findings()) {
            if (p.matcher(f.message()).find()) return f;
        }
        return null;
    }

    private static Finding pick(FindingReporter r, java.util.function.Predicate<Finding> pred) {
        for (Finding f : r.findings()) if (pred.test(f)) return f;
        return null;
    }

    private static String valueOf(JsonObject args) {
        return args.has("value") && !args.get("value").isJsonNull()
                ? args.get("value").getAsString() : "";
    }

    private static String ruleIdFromKind(Finding f) {
        return switch (f.kind()) {
            case TAINT_FLOW        -> "fathom:CWE-668";
            case BUFFER_OVERFLOW   -> "fathom:CWE-121";
            case MEMORY_LEAK       -> "fathom:CWE-401";
            case USE_AFTER_FREE    -> "fathom:CWE-416";
            case DOUBLE_FREE       -> "fathom:CWE-415";
            case NULL_DEREFERENCE  -> "fathom:CWE-476";
            case UNINITIALISED_READ-> "fathom:CWE-457";
            case INTEGER_OVERFLOW  -> "fathom:CWE-190";
            case DIVISION_BY_ZERO  -> "fathom:CWE-369";
            case SUSPICIOUS_PATH   -> "fathom:PATH";
            default -> "fathom:" + f.kind().name();
        };
    }

    private static String renderFinding(Finding f) {
        StringBuilder sb = new StringBuilder();
        sb.append("kind=").append(f.kind().name()).append('\n');
        sb.append("severity=").append(f.severity().name()).append('\n');
        sb.append("ruleIdHint=").append(ruleIdFromKind(f)).append('\n');
        sb.append("message=").append(f.message()).append('\n');
        if (f.function() != null) {
            sb.append("function=").append(f.function().name()).append('\n');
        }
        if (f.atInstruction() != null) {
            sb.append("instruction=")
              .append(f.atInstruction().getClass().getSimpleName())
              .append('\n');
            sb.append("instruction.text=")
              .append(snippet(f.atInstruction()))
              .append('\n');
        }
        if (f.location() != null) {
            SourceLocation l = f.location();
            sb.append("location=").append(l.file())
              .append(':').append(l.startLine())
              .append(':').append(l.startColumn()).append('\n');
            l.previewLine().ifPresent(s -> {
                sb.append("sourceText=").append(s).append('\n');
            });
        }
        if (f.counterexample() != null) {
            sb.append("counterexample=").append(f.counterexample()).append('\n');
        }
        return sb.toString();
    }

    private static String snippet(Object o) {
        if (o == null) return "";
        String s = o.toString();
        if (s.length() > 240) s = s.substring(0, 237) + "...";
        return s.replace('\n', ' ').trim();
    }
}
