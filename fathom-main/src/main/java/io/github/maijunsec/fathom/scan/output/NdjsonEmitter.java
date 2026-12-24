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
package io.github.maijunsec.fathom.scan.output;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.reporter.format.PathLocation;
import io.github.maijunsec.fathom.dfa.rule.RuleId;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.DataFlow;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.Location;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.RuleDefinition;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.reporter.format.TextRange;
import io.github.maijunsec.fathom.scan.ScanConfig;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * Streaming NDJSON / aggregate-JSON report emitter.
 *
 * <h2>Output modes</h2>
 * <ul>
 *   <li><b>{@link Mode#AGGREGATE_JSON}</b> &mdash; one big
 *       JSON document with a top-level {@code "issues": [...]}
 *       array and a {@code "rules": {...}} map. Use this
 *       for small / medium projects (鈮?100k findings) and
 *       when downstream tools need a single document
 *       to parse.</li>
 *   <li><b>{@link Mode#NDJSON}</b> &mdash; one finding per
 *       line, plus a one-line {@code "rules": [...]}
 *       preamble and a one-line {@code "summary": ...}
 *       postamble. Use this for huge codebases where the
 *       aggregate document would not fit in memory, and
 *       for piping into a downstream tool that consumes
 *       findings incrementally (SARIF converters, CI
 *       dashboards, baseline diffs, ...).</li>
 * </ul>
 *
 * <h2>Per-finding schema</h2>
 * <p>Each emitted finding has the form:</p>
 * <pre>
 * {
 *   "ruleId":     "7c2b3a8e-4d1a-4e9f-9a1b-2c3d4e5f6a7b",
 *   "ruleName":   "NULL_POINTER_DEREFERENCE",
 *   "severity":   "HIGH",
 *   "type":       "VULNERABILITY",
 *   "message":    "Dereference of 'p' that is known to be null.",
 *   "location":   { "filePath": "...", "startLine": 42, "endLine": 42, "kind": "sink" },
 *   "function":   "bad",
 *   "sourceFile": "/abs/path/to/file.c",
 *   "flows": [
 *     { "locations": [
 *         { "kind": "source",      "filePath": "...", "line": 39, "message": "calloc returns NULL" },
 *         { "kind": "passthrough", "filePath": "...", "line": 40, "message": "..." },
 *         { "kind": "sink",        "filePath": "...", "line": 42, "message": "if (p)" }
 *       ]
 *     }
 *   ]
 * }
 * </pre>
 *
 * <h2>Path semantics</h2>
 * <p>The {@code flows} array is the data-flow trace
 * (source-to-sink). When the underlying checker recorded
 * a {@link SuspiciousPath#getLocations()}, the trace
 * follows the recorded order. When the path is empty (the
 * legacy / pre-R113 case), the emitter falls back to a
 * single SINK location and the {@code location} field
 * carries the bug point.</p>
 *
 * <h2>Threading</h2>
 * One writer thread. Concurrent finders from the engine
 * are serialized through the {@link #emit} method's
 * monitor. Aggregating all findings at the end of a run
 * and then emitting them is the typical use; streaming
 * mode is for projects where the in-memory list would be
 * too big.
 */
public final class NdjsonEmitter implements OutputBackend {

    /** Document layout. */
    public enum Mode {
        /** Single big JSON document. */
        AGGREGATE_JSON,
        /** Line-delimited JSON. One finding per line, plus
         *  a {@code rules} preamble and a {@code summary}
         *  postamble. */
        NDJSON
    }

    private final Writer w;
    private final Mode mode;
    private final boolean pretty;
    private final List<ReportIssue> issues = new ArrayList<>();
    private final Map<String, RuleDefinition> rules = new HashMap<>();
    private final Map<String, RuleId> ruleIds = new HashMap<>();
    private final AtomicBoolean open = new AtomicBoolean(true);
    private final AtomicLong findingCount = new AtomicLong();
    private volatile io.github.maijunsec.fathom.reporter.ScanCompleteness completeness =
            io.github.maijunsec.fathom.reporter.ScanCompleteness.allComplete();
    private long startedAtMs = System.currentTimeMillis();

    public NdjsonEmitter(Path file, Mode mode, boolean pretty) {
        this(openFile(file), mode, pretty);
    }

    public NdjsonEmitter(OutputStream out, Mode mode, boolean pretty) {
        this.w = new BufferedWriter(new OutputStreamWriter(
                out, StandardCharsets.UTF_8));
        this.mode = Objects.requireNonNull(mode, "mode");
        this.pretty = pretty;
        writeHeader();
    }

    private static OutputStream openFile(Path file) {
        try {
            return Files.newOutputStream(file,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private void writeHeader() {
        if (mode == Mode.NDJSON) {
            // NDJSON preamble: a one-line { "type": "header", "rules": [...] }.
            // Downstream tools (e.g. SARIF converters) read this
            // once at the start of the stream.
            // We defer emitting it until the first rule is
            // registered, otherwise we'd write a half-formed
            // document. emit(Issue) flushes the header on
            // first call.
        } else {
            // Aggregate JSON: emit "{\n  \"rules\": [ ... ],\n  \"issues\": ["
            // and close the issues array + final } in close().
        }
    }

    /** Register a rule so the report includes its
     *  metadata. Safe to call multiple times for the same
     *  rule id. */
    @Override
    public synchronized void registerRule(String ruleUuid,
                                          String ruleName,
                                          String description,
                                          Severity severity,
                                          IssueType type,
                                          List<String> tags) {
        if (rules.containsKey(ruleUuid)) return;
        rules.put(ruleUuid, new RuleDefinition(
                ruleUuid, ruleName, description, severity, type,
                tags == null ? List.of() : tags));
    }

    /** Register a rule from a {@link RuleId} + severity
     *  bundle. Convenience for the rule-driven pipeline. */
    public synchronized void registerRule(RuleId id, String description,
                                          Severity severity, IssueType type,
                                          List<String> cwe) {
        registerRule(id.uuid().toString(), id.name(),
                description, severity, type, cwe);
    }

    /** Append one finding. */
    @Override
    public void emit(ReportIssue issue) {
        if (!open.get()) {
            throw new IllegalStateException("emitter is closed");
        }
        synchronized (this) {
            flushHeaderIfPending();
            if (mode == Mode.NDJSON) {
                try {
                    w.write(toJsonIssue(issue));
                    w.write('\n');
                } catch (IOException ex) {
                    throw new UncheckedIOException(ex);
                }
            } else {
                issues.add(issue);
            }
            findingCount.incrementAndGet();
        }
    }

    /** Internal: tracks whether the rules preamble has been
     *  written in NDJSON mode. */
    private boolean headerFlushed = false;

    /** Append a Finding straight from a FindingReporter.
     *  Convenience for the engine integration. */
    @Override
    public void emitFromReporter(FindingReporter reporter,
                                   ScanConfig cfg) {
        for (Finding f : reporter.findings()) {
            ReportIssue ri = convert(f, cfg, reporter);
            emit(ri);
        }
    }

    private ReportIssue convert(Finding f, ScanConfig cfg,
                                FindingReporter reporter) {
        TacProgram prog = null;
        TacFunction fn = f.function();
        // R113: when the checker populated the explicit
        // source-to-sink path, render it as a DataFlow.
        // Otherwise (pre-R113 checkers) flows stays empty
        // and we fall back to a single SINK location.
        List<DataFlow> flows = convertPathLocations(f.pathLocations());
        if (fn != null) {
            // The function is part of a TacProgram; the
            // reporter doesn't carry the program reference.
            // We synthesize a location from the at-instruction
            // / function name + use the rule id from the
            // checker's id() if available.
            Location loc = Location.sink(
                    f.message(),
                    f.location() == null ? null
                            : f.location().file(),
                    f.location() == null ? null
                            : new TextRange(f.location().startLine(),
                                    f.location().startColumn(),
                                    f.location().endLine(),
                                    f.location().endColumn()));
            String rid = f.ruleId();
            String name = rid; // default; we don't have UUID here
            if (rid != null && rid.startsWith("fathom:")) {
                // legacy: fathom:CWE-XXX
                name = rid.substring("fathom:".length());
            }
            return new ReportIssue(
                    rid == null ? "unknown" : rid,
                    rid == null ? "Unknown rule" : name,
                    severityOf(f.severity()),
                    IssueType.VULNERABILITY,
                    loc, flows);
        }
        Location loc = Location.primary(f.message(),
                f.location() == null ? null : f.location().file(),
                f.location() == null ? null
                        : new TextRange(f.location().startLine(),
                                f.location().startColumn(),
                                f.location().endLine(),
                                f.location().endColumn()));
        return new ReportIssue(
                f.ruleId() == null ? "unknown" : f.ruleId(),
                f.ruleId() == null ? "Unknown" : f.ruleId(),
                severityOf(f.severity()),
                IssueType.VULNERABILITY,
                loc, flows);
    }

    /** R113: convert a list of {@link PathLocation}
     *  (carried on a {@link Finding}) into a single
     *  {@link DataFlow} entry. Returns an empty list if
     *  the path is empty or fails validation (no source /
     *  no sink). */
    private static List<DataFlow> convertPathLocations(
            java.util.List<PathLocation> path) {
        if (path == null || path.isEmpty()) return List.of();
        boolean hasSource = false, hasSink = false;
        for (PathLocation p : path) {
            if (p.kind() == PathLocation.Kind.SOURCE) hasSource = true;
            if (p.kind() == PathLocation.Kind.SINK)   hasSink   = true;
        }
        if (!hasSource || !hasSink) return List.of();
        java.util.List<Location> locs = new java.util.ArrayList<>(path.size());
        for (PathLocation p : path) {
            String kind = switch (p.kind()) {
                case SOURCE        -> Location.Type.SOURCE;
                case SINK          -> Location.Type.SINK;
                case PASSTHROUGH   -> Location.Type.PASSTHROUGH;
                case FUNCTION_CALL -> Location.Type.FUNCTION_CALL;
            };
            // We don't have a SourceMap here (the Finding
            // doesn't carry the TacProgram reference), so
            // line/column is null. The runner's
            // buildIssue() path is the SourceMap-aware
            // version; this one is the legacy
            // Finding-only path used by unit tests.
            locs.add(new Location(
                    p.message().isBlank() ? null : p.message(),
                    p.function() == null ? null
                            : (p.function().qualifiedName() == null
                                    ? p.function().name()
                                    : p.function().qualifiedName()),
                    null, kind));
        }
        return List.of(new DataFlow(locs));
    }

    private static Severity severityOf(Finding.Severity s) {
        if (s == null) return Severity.MEDIUM;
        return switch (s) {
            case CRITICAL, HIGH -> Severity.HIGH;
            case MEDIUM       -> Severity.MEDIUM;
            case LOW, INFO    -> Severity.LOW;
        };
    }

    private void flushHeaderIfPending() {
        if (mode != Mode.NDJSON) return;
        if (headerFlushed) return;
        if (rules.isEmpty()) return;  // wait until at least one rule is registered
        headerFlushed = true;
        try {
            StringBuilder sb = new StringBuilder(64 + rules.size() * 96);
            sb.append("{\"type\":\"header\",\"rules\":[");
            boolean first = true;
            for (RuleDefinition rd : rules.values()) {
                if (!first) sb.append(',');
                first = false;
                sb.append(ruleJson(rd));
            }
            sb.append("]}\n");
            w.write(sb.toString());
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    /** Convert a {@link SuspiciousPath} into the
     *  {@code flows} JSON array. */
    public static List<DataFlow> flowsOf(SuspiciousPath path) {
        if (path == null) return List.of();
        List<PathLocation> locs = path.locations();
        if (locs == null || locs.isEmpty()) return List.of();
        List<Location> jsons = new ArrayList<>(locs.size());
        for (PathLocation l : locs) {
            TacInstruction ins = l.instruction();
            String file = null;
            TextRange range = null;
            if (ins != null) {
                TacFunction fn = l.function();
                file = fn == null ? null
                        : (fn.qualifiedName() == null
                                ? fn.name() : fn.qualifiedName());
                // Line/column resolution requires the
                // TacProgram's SourceMap; the
                // SuspiciousPath doesn't carry it. The
                // engine-side emit() helper resolves the
                // line numbers via a SourceMap-aware path
                // builder before calling this method.
            }
            String kind = switch (l.kind()) {
                case SOURCE        -> Location.Type.SOURCE;
                case SINK          -> Location.Type.SINK;
                case PASSTHROUGH   -> Location.Type.PASSTHROUGH;
                case FUNCTION_CALL -> Location.Type.FUNCTION_CALL;
            };
            jsons.add(new Location(
                    l.message().isBlank() ? null : l.message(),
                    file, range, kind));
        }
        return List.of(new DataFlow(jsons));
    }

    /** Serialize one issue as a single-line JSON string. */
    public String toJsonIssue(ReportIssue issue) {
        // Hand-rolled to keep streaming cost low (no Gson
        // for every finding). We use Gson once for the
        // header / aggregate document; the per-finding
        // path is the hot one.
        StringBuilder sb = new StringBuilder(256);
        sb.append('{');
        appendKv(sb, "ruleId", quote(issue.ruleId()), true);
        if (issue.ruleDescription() != null) {
            appendKv(sb, "ruleName", quote(issue.ruleDescription()), false);
        }
        appendKv(sb, "severity", quote(issue.severity().name()), false);
        if (issue.type() != null) {
            appendKv(sb, "type", quote(issue.type().name()), false);
        }
        if (issue.issueLocation() != null) {
            appendKv(sb, "location", locJson(issue.issueLocation()), false);
        }
        if (issue.flows() != null && !issue.flows().isEmpty()) {
            sb.append(",\"flows\":[");
            boolean first = true;
            for (DataFlow flow : issue.flows()) {
                if (!first) sb.append(',');
                first = false;
                sb.append("{\"locations\":[");
                boolean firstL = true;
                for (Location l : flow.locations()) {
                    if (!firstL) sb.append(',');
                    firstL = false;
                    sb.append(locJson(l));
                }
                sb.append("]}");
            }
            sb.append(']');
        }
        sb.append('}');
        return sb.toString();
    }

    private void appendKv(StringBuilder sb, String k, String v, boolean first) {
        if (!first) sb.append(',');
        sb.append('"').append(k).append("\":").append(v);
    }

    private String quote(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"'  -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private String locJson(Location l) {
        StringBuilder sb = new StringBuilder(96);
        sb.append('{');
        boolean first = true;
        if (l.message() != null) {
            appendKv(sb, "message", quote(l.message()), first); first = false;
        }
        if (l.filePath() != null) {
            appendKv(sb, "filePath", quote(l.filePath()), first); first = false;
        }
        if (l.textRange() != null) {
            TextRange r = l.textRange();
            sb.append(first ? "" : ",").append("\"range\":{");
            appendKv(sb, "startLine", String.valueOf(r.startLine()), true);
            appendKv(sb, "startColumn", String.valueOf(r.startColumn()), false);
            appendKv(sb, "endLine", String.valueOf(r.endLine()), false);
            appendKv(sb, "endColumn", String.valueOf(r.endColumn()), false);
            sb.append('}');
            first = false;
        }
        if (l.type() != null) {
            appendKv(sb, "kind", quote(l.type()), first); first = false;
        }
        sb.append('}');
        return sb.toString();
    }

    /** Flush + close. Emits the closing brace in
     *  AGGREGATE_JSON mode, the summary line in NDJSON
     *  mode. After close() the emitter is unusable. */
    @Override
    public void close() {
        if (!open.compareAndSet(true, false)) return;
        synchronized (this) {
            try {
                if (mode == Mode.NDJSON) {
                    // summary line
                    w.write("{\"type\":\"summary\",\"findings\":");
                    w.write(String.valueOf(findingCount.get()));
                    w.write(",\"elapsedMs\":");
                    w.write(String.valueOf(System.currentTimeMillis() - startedAtMs));
                    w.write(",\"completeness\":");
                    w.write(completenessJson());
                    w.write("}\n");
                } else {
                    w.write("{\n  \"rules\": [");
                    boolean first = true;
                    for (RuleDefinition rd : rules.values()) {
                        if (!first) w.write(',');
                        first = false;
                        w.write('\n');
                        w.write("    ");
                        w.write(ruleJson(rd));
                    }
                    w.write("\n  ],\n  \"issues\": [");
                    first = true;
                    for (ReportIssue ri : issues) {
                        if (!first) w.write(',');
                        first = false;
                        w.write('\n');
                        w.write("    ");
                        w.write(toJsonIssue(ri));
                    }
                    w.write("\n  ],\n  \"summary\": {");
                    w.write("\"findings\":");
                    w.write(String.valueOf(findingCount.get()));
                    w.write(",\"elapsedMs\":");
                    w.write(String.valueOf(System.currentTimeMillis() - startedAtMs));
                    w.write(",\"completeness\":");
                    w.write(completenessJson());
                    w.write("}\n}");
                }
                w.flush();
            } catch (IOException ex) {
                throw new UncheckedIOException(ex);
            } finally {
                try { w.close(); } catch (IOException ignored) {}
            }
        }
    }

    private String ruleJson(RuleDefinition rd) {
        StringBuilder sb = new StringBuilder(128);
        sb.append('{');
        appendKv(sb, "id", quote(rd.id()), true);
        appendKv(sb, "name", quote(rd.name()), false);
        if (rd.description() != null) {
            appendKv(sb, "description", quote(rd.description()), false);
        }
        appendKv(sb, "severity", quote(rd.severity().name()), false);
        if (rd.type() != null) {
            appendKv(sb, "type", quote(rd.type().name()), false);
        }
        if (rd.tags() != null && !rd.tags().isEmpty()) {
            sb.append(",\"tags\":[");
            boolean first = true;
            for (String t : rd.tags()) {
                if (!first) sb.append(',');
                first = false;
                sb.append(quote(t));
            }
            sb.append(']');
        }
        sb.append('}');
        return sb.toString();
    }

    @Override
    public long findingCount() { return findingCount.get(); }
    public Mode mode()          { return mode; }

    @Override
    public void setCompleteness(io.github.maijunsec.fathom.reporter.ScanCompleteness completeness) {
        if (completeness != null) this.completeness = completeness;
    }

    /**
     * The completeness record as JSON.
     *
     * <p>It is written even when the scan was complete: a reader that
     * sees no {@code completeness} key cannot tell "nothing was found"
     * from "the report does not say", and the whole point of the
     * channel is that the two are different statements.</p>
     */
    private String completenessJson() {
        StringBuilder sb = new StringBuilder(128);
        sb.append("{\"complete\":");
        sb.append(completeness.complete());
        sb.append(",\"notes\":[");
        boolean first = true;
        for (String n : completeness.notes()) {
            if (!first) sb.append(',');
            first = false;
            sb.append(quote(n));
        }
        sb.append("]}");
        return sb.toString();
    }
}
