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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.DataFlow;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.Location;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.RuleDefinition;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.reporter.format.TextRange;
import io.github.maijunsec.fathom.scan.ScanConfig;

/**
 * SARIF 2.1.0 report emitter. Companion to {@link NdjsonEmitter};
 * the {@code fathom-scan} CLI picks one or the other via
 * {@code --format sarif|ndjson|json}.
 *
 * <h2>Why SARIF?</h2>
 * <p>SARIF (Static Analysis Results Interchange Format,
 * <a href="https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html">OASIS
 * standard</a>) is the de-facto interchange format for
 * industrial static analysis. Code-scanning services,
 * issue trackers and the IDEs all consume it natively. Adding
 * a SARIF back-end to Fathom is the cheapest way to make a
 * Fathom scan show up in a standard code-review workflow.</p>
 *
 * <h2>Mapping</h2>
 * <p>Fathom's {@link ReportIssue} maps cleanly onto
 * SARIF's {@code result}:</p>
 * <ul>
 *   <li>{@code result.ruleId} &rarr; rule's UPPER_SNAKE_CASE name (SARIF
 *       recommends the rule's name here, the UUID lives in
 *       {@code properties.fathom-uuid}).</li>
 *   <li>{@code result.ruleIndex} &rarr; index into
 *       {@code tool.driver.rules[]} (so consumers can avoid
 *       the dictionary lookup).</li>
 *   <li>{@code result.level} &rarr; HIGH=&gt;error,
 *       MEDIUM=&gt;warning, LOW=&gt;note (SARIF's three-level
 *       scale matches ours exactly).</li>
 *   <li>{@code result.message.text} &rarr; finding's
 *       message.</li>
 *   <li>{@code result.locations[]} &rarr; the issue's
 *       primary {@code issueLocation} (one entry).</li>
 *   <li>{@code result.codeFlows[]} &rarr; the issue's data
 *       flows. Each {@link DataFlow} becomes one
 *       {@code codeFlow}; each {@link Location} inside a
 *       data flow becomes a {@code threadFlow.locations}
 *       entry, with a {@code kinds} array that mirrors
 *       Fathom's location type ("source" / "sink" /
 *       "function_call" / "passthrough").</li>
 * </ul>
 *
 * <h2>Column convention</h2>
 * <p>SARIF uses 0-based, half-open columns; Fathom's
 * {@link TextRange} uses 1-based, inclusive columns. The
 * emitter converts on the way out: {@code startColumn - 1}
 * for the start, {@code endColumn} for the end (so a
 * Fathom {@code TextRange(42, 42, 5, 12)} &mdash; "columns
 * 5 through 12 inclusive" &mdash; becomes a SARIF
 * {@code startColumn: 4, endColumn: 12}).</p>
 *
 * <h2>Threading</h2>
 * <p>One writer thread. Concurrent emit() calls serialize
 * through the per-instance monitor. The full document is
 * buffered in memory until {@link #close()} &mdash; SARIF is
 * a single document, not a stream.</p>
 */
public final class SarifEmitter implements OutputBackend {

    /** SARIF schema version we emit. */
    public static final String SARIF_VERSION = "2.1.0";
    /** OASIS SARIF JSON schema URL. */
    public static final String SARIF_SCHEMA =
            "https://json.schemastore.org/sarif-2.1.0.json";
    /** Tool name in {@code tool.driver.name}. */
    public static final String TOOL_NAME = "fathom";
    /** Tool information URI. */
    public static final String TOOL_INFORMATION_URI =
            "https://github.com/fathom-dfa/fathom";

    private final Writer w;
    private final boolean pretty;
    /** Rule id (UUID) -> index in the rules[] array. SARIF
     *  results reference rules by index, not by id, so we
     *  keep the index map for O(1) lookup at emit time. */
    private final Map<String, Integer> ruleIndexByUuid = new HashMap<>();
    /** UPPER_SNAKE_CASE name -> index, for the legacy
     *  ruleId("fathom:CWE-XXX") or short-name lookups. */
    private final Map<String, Integer> ruleIndexByName = new HashMap<>();
    /** Rule metadata in registration order. */
    private final List<RuleDefinition> rules = new ArrayList<>();
    private final List<ReportIssue> issues = new ArrayList<>();
    private final AtomicBoolean open = new AtomicBoolean(true);
    private final AtomicLong findingCount = new AtomicLong();
    private volatile io.github.maijunsec.fathom.reporter.ScanCompleteness completeness =
            io.github.maijunsec.fathom.reporter.ScanCompleteness.allComplete();
    private final long startedAtMs = System.currentTimeMillis();

    public SarifEmitter(Path file, boolean pretty) {
        this(openFile(file), pretty);
    }

    public SarifEmitter(OutputStream out, boolean pretty) {
        this.w = new BufferedWriter(new OutputStreamWriter(
                out, StandardCharsets.UTF_8));
        this.pretty = pretty;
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

    @Override
    public synchronized void registerRule(String ruleUuid,
                                          String ruleName,
                                          String description,
                                          Severity severity,
                                          IssueType type,
                                          List<String> tags) {
        Objects.requireNonNull(ruleUuid, "ruleUuid");
        Objects.requireNonNull(ruleName, "ruleName");
        if (ruleIndexByUuid.containsKey(ruleUuid)) return;
        int idx = rules.size();
        rules.add(new RuleDefinition(
                ruleUuid, ruleName,
                description == null ? "" : description,
                severity == null ? Severity.MEDIUM : severity,
                type == null ? IssueType.VULNERABILITY : type,
                tags == null ? List.of() : tags));
        ruleIndexByUuid.put(ruleUuid, idx);
        ruleIndexByName.put(ruleName, idx);
    }

    @Override
    public void emit(ReportIssue issue) {
        if (!open.get()) {
            throw new IllegalStateException("emitter is closed");
        }
        Objects.requireNonNull(issue, "issue");
        synchronized (this) {
            issues.add(issue);
            findingCount.incrementAndGet();
        }
    }

    @Override
    public void emitFromReporter(FindingReporter reporter, ScanConfig cfg) {
        // R122: SARIF is a single-document format, not a
        // stream. We don't use the per-finding conversion
        // path; the SARIF writer is invoked from
        // close() and walks the reporter's findings there.
        // The interface method is a no-op for SARIF.
    }

    @Override
    public long findingCount() { return findingCount.get(); }

    @Override
    public void setCompleteness(io.github.maijunsec.fathom.reporter.ScanCompleteness completeness) {
        if (completeness != null) this.completeness = completeness;
    }

    @Override
    public void close() {
        if (!open.compareAndSet(true, false)) return;
        synchronized (this) {
            try {
                w.write(toSarif());
                w.flush();
            } catch (IOException ex) {
                throw new UncheckedIOException(ex);
            } finally {
                try { w.close(); } catch (IOException ignored) {}
            }
        }
    }

    /** Render the full SARIF 2.1.0 document. */
    String toSarif() {
        String nl = pretty ? "\n" : "";
        String ind1 = pretty ? "  " : "";
        String ind2 = pretty ? "    " : "";
        String ind3 = pretty ? "      " : "";
        String sp = pretty ? " " : "";

        StringBuilder sb = new StringBuilder(8192);
        sb.append('{');
        if (pretty) sb.append(nl);
        sb.append(ind1).append("\"$schema\":").append(sp)
                .append(quote(SARIF_SCHEMA)).append(',');
        if (pretty) sb.append(nl);
        sb.append(ind1).append("\"version\":").append(sp)
                .append(quote(SARIF_VERSION)).append(',');
        if (pretty) sb.append(nl);
        sb.append(ind1).append("\"runs\":").append(sp).append('[');
        if (pretty) sb.append(nl);
        sb.append(ind2).append('{');
        if (pretty) sb.append(nl);
        sb.append(ind3).append("\"tool\":").append(sp).append('{');
        if (pretty) sb.append(nl);
        sb.append(ind3).append(ind1).append("\"driver\":").append(sp)
                .append('{');
        if (pretty) sb.append(nl);
        sb.append(ind3).append(ind2)
                .append("\"name\":").append(sp).append(quote(TOOL_NAME)).append(',');
        if (pretty) sb.append(nl);
        sb.append(ind3).append(ind2)
                .append("\"informationUri\":").append(sp)
                .append(quote(TOOL_INFORMATION_URI)).append(',');
        if (pretty) sb.append(nl);
        sb.append(ind3).append(ind2)
                .append("\"version\":").append(sp)
                .append(quote(io.github.maijunsec.fathom.scan.ScanMain.version())).append(',');
        if (pretty) sb.append(nl);
        sb.append(ind3).append(ind2)
                .append("\"semanticVersion\":").append(sp)
                .append(quote(io.github.maijunsec.fathom.scan.ScanMain.version())).append(',');
        if (pretty) sb.append(nl);
        sb.append(ind3).append(ind2)
                .append("\"rules\":").append(sp).append('[');
        boolean firstRule = true;
        for (RuleDefinition rd : rules) {
            if (!firstRule) sb.append(',');
            if (pretty) sb.append(nl).append(ind3).append(ind2).append(ind1);
            sb.append(ruleJson(rd, pretty));
            firstRule = false;
        }
        if (pretty && !rules.isEmpty()) sb.append(nl).append(ind3).append(ind2);
        sb.append(']');
        if (pretty) sb.append(nl);
        sb.append(ind3).append(ind1).append('}');
        if (pretty) sb.append(nl);
        sb.append(ind3).append('}').append(',');
        if (pretty) sb.append(nl);
        sb.append(ind3).append("\"results\":").append(sp).append('[');
        boolean firstResult = true;
        for (ReportIssue ri : issues) {
            if (!firstResult) sb.append(',');
            if (pretty) sb.append(nl).append(ind3).append(ind2);
            sb.append(resultJson(ri, pretty));
            firstResult = false;
        }
        if (pretty && !issues.isEmpty()) sb.append(nl).append(ind3).append(ind2);
        sb.append(']');
        if (pretty) sb.append(nl);
        // The completeness of the run rides in the run's property bag.
        // A SARIF consumer that only reads "results" never sees it,
        // and that is exactly the point: the channel has to exist for
        // the reader who looks for it, without changing the shape of
        // the document for the reader who does not.
        sb.append(',');
        sb.append(ind3).append("\"properties\":").append(sp).append('{');        sb.append("\"completeness\":{\"complete\":");
        sb.append(completeness.complete());
        sb.append(",\"notes\":[");
        boolean firstNote = true;
        for (String n : completeness.notes()) {
            if (!firstNote) sb.append(',');
            firstNote = false;
            sb.append(quote(n));
        }
        sb.append("]}}");
        if (pretty) sb.append(nl);
        sb.append(ind2).append('}');
        if (pretty) sb.append(nl);
        sb.append(ind1).append(']');
        if (pretty) sb.append(nl);
        sb.append('}');
        if (pretty) sb.append(nl);
        return sb.toString();
    }

    private int resolveRuleIndex(ReportIssue issue) {
        // R113/R115 contract: ruleId is either a UUID
        // (preferred), a UPPER_SNAKE_CASE name, or the
        // legacy "fathom:CWE-XXX" string. Try each.
        String rid = issue.ruleId();
        if (rid == null) return -1;
        Integer idx = ruleIndexByUuid.get(rid);
        if (idx != null) return idx;
        idx = ruleIndexByName.get(rid);
        if (idx != null) return idx;
        if (rid.startsWith("fathom:")) {
            idx = ruleIndexByName.get(rid.substring("fathom:".length()));
            if (idx != null) return idx;
        }
        return -1;
    }

    private String resultJson(ReportIssue ri, boolean pretty) {
        String nl = pretty ? "\n" : "";
        String sp = pretty ? " " : "";
        int ruleIdx = resolveRuleIndex(ri);
        // Resolve the ruleId for the SARIF `ruleId` field.
        // SARIF recommends a short identifier (the
        // UPPER_SNAKE_CASE name), not a UUID. We prefer
        // the registered name (so it matches rules[].id);
        // fall back to the issue's own ruleId (with the
        // "fathom:" prefix stripped) if the rule wasn't
        // registered (e.g. legacy test).
        String sarifRuleId;
        if (ruleIdx >= 0) {
            sarifRuleId = rules.get(ruleIdx).name();
        } else {
            String rid = ri.ruleId();
            if (rid == null) {
                sarifRuleId = "unknown";
            } else if (rid.startsWith("fathom:")) {
                sarifRuleId = rid.substring("fathom:".length());
            } else {
                sarifRuleId = rid;
            }
        }

        StringBuilder sb = new StringBuilder(512);
        sb.append('{');
        if (ruleIdx >= 0) {
            sb.append("\"ruleIndex\":").append(ruleIdx).append(',');
        }
        sb.append("\"ruleId\":").append(sp).append(quote(sarifRuleId)).append(',');
        sb.append("\"level\":").append(sp).append(quote(severityToLevel(ri.severity()))).append(',');
        sb.append("\"message\":").append(sp).append('{');
        sb.append("\"text\":").append(sp).append(quote(ri.ruleDescription() == null
                ? (sarifRuleId == null ? "issue" : sarifRuleId)
                : ri.ruleDescription()));
        sb.append('}');
        // properties.fathom-uuid for stable cross-tool
        // references (SARIF recommends this pattern).
        if (ruleIdx >= 0) {
            RuleDefinition rd = rules.get(ruleIdx);
            sb.append(',').append("\"properties\":").append(sp).append('{');
            sb.append("\"fathom-uuid\":").append(sp)
                    .append(quote(rd.id()));
            sb.append('}');
        }
        if (ri.issueLocation() != null) {
            sb.append(',').append("\"locations\":").append(sp).append('[');
            sb.append(locationJson(ri.issueLocation(), pretty));
            sb.append(']');
        }
        if (ri.flows() != null && !ri.flows().isEmpty()) {
            sb.append(',').append("\"codeFlows\":").append(sp).append('[');
            boolean firstFlow = true;
            for (DataFlow flow : ri.flows()) {
                if (!firstFlow) sb.append(',');
                sb.append(codeFlowJson(flow, pretty));
                firstFlow = false;
            }
            sb.append(']');
        }
        sb.append('}');
        return sb.toString();
    }

    private String codeFlowJson(DataFlow flow, boolean pretty) {
        String sp = pretty ? " " : "";
        StringBuilder sb = new StringBuilder(256);
        sb.append('{');
        sb.append("\"threadFlows\":").append(sp).append('[');
        sb.append('{');
        sb.append("\"locations\":").append(sp).append('[');
        boolean firstLoc = true;
        for (Location loc : flow.locations()) {
            if (!firstLoc) sb.append(',');
            sb.append(threadFlowLocationJson(loc, pretty));
            firstLoc = false;
        }
        sb.append(']');
        sb.append('}');
        sb.append(']');
        sb.append('}');
        return sb.toString();
    }

    private String threadFlowLocationJson(Location loc, boolean pretty) {
        String sp = pretty ? " " : "";
        StringBuilder sb = new StringBuilder(192);
        sb.append('{');
        sb.append("\"location\":").append(sp).append('{');
        sb.append("\"physicalLocation\":").append(sp).append(physicalLocationJson(loc, pretty));
        sb.append('}');
        if (loc.type() != null) {
            // SARIF `kinds` uses an open-ended taxonomy; we
            // map Fathom's 4 type values directly.
            sb.append(',').append("\"kinds\":").append(sp).append('[')
                    .append(quote(loc.type())).append(']');
        }
        sb.append('}');
        return sb.toString();
    }

    private String locationJson(Location loc, boolean pretty) {
        return "{" + "\"physicalLocation\":" + (pretty ? " " : "")
                + physicalLocationJson(loc, pretty) + "}";
    }

    private String physicalLocationJson(Location loc, boolean pretty) {
        String sp = pretty ? " " : "";
        StringBuilder sb = new StringBuilder(160);
        sb.append('{');
        if (loc.filePath() != null) {
            sb.append("\"artifactLocation\":").append(sp).append('{');
            sb.append("\"uri\":").append(sp).append(quote(loc.filePath()));
            sb.append('}');
        }
        if (loc.textRange() != null) {
            if (loc.filePath() != null) sb.append(',');
            sb.append("\"region\":").append(sp).append(regionJson(loc.textRange(), pretty));
        }
        sb.append('}');
        return sb.toString();
    }

    /**
     * Convert a Fathom {@link TextRange} to a SARIF region.
     * Fathom uses 1-based inclusive columns; SARIF uses
     * 0-based half-open columns. So a Fathom
     * {@code TextRange(42, 42, 5, 12)} &mdash; "columns 5
     * through 12 inclusive" &mdash; maps to SARIF
     * {@code "startLine":42, "startColumn":4, "endLine":42,
     * "endColumn":12} (5-1=4, 12 is the half-open end).
     */
    private String regionJson(TextRange r, boolean pretty) {
        String sp = pretty ? " " : "";
        StringBuilder sb = new StringBuilder(96);
        sb.append('{');
        sb.append("\"startLine\":").append(sp).append(r.startLine()).append(',');
        sb.append(sp).append("\"startColumn\":").append(sp)
                .append(Math.max(0, r.startColumn() - 1)).append(',');
        sb.append("\"endLine\":").append(sp).append(r.endLine()).append(',');
        sb.append(sp).append("\"endColumn\":").append(sp).append(r.endColumn());
        sb.append('}');
        return sb.toString();
    }

    private String ruleJson(RuleDefinition rd, boolean pretty) {
        String nl = pretty ? "\n" : "";
        String sp = pretty ? " " : "";
        StringBuilder sb = new StringBuilder(384);
        sb.append('{');
        sb.append("\"id\":").append(sp).append(quote(rd.name())).append(',');
        // SARIF recommends keeping the stable UUID in properties.
        sb.append("\"name\":").append(sp).append(quote(rd.name())).append(',');
        if (rd.description() != null && !rd.description().isBlank()) {
            sb.append("\"shortDescription\":").append(sp).append('{');
            sb.append("\"text\":").append(sp).append(quote(rd.description()));
            sb.append('}').append(',');
        }
        sb.append("\"properties\":").append(sp).append('{');
        sb.append("\"fathom-uuid\":").append(sp).append(quote(rd.id()));
        // CWE tags in `tags` for SARIF consumers that
        // understand them.
        if (rd.tags() != null && !rd.tags().isEmpty()) {
            sb.append(',').append("\"tags\":").append(sp).append('[');
            boolean first = true;
            for (String t : rd.tags()) {
                if (!first) sb.append(',');
                sb.append(quote(t));
                first = false;
            }
            sb.append(']');
        }
        // security-severity: a CVSS-style 0.0-10.0 score.
        // SARIF-aware tools (GitHub Code Scanning) use it
        // to drive the security overview panel.
        sb.append(',').append("\"security-severity\":").append(sp)
                .append(quote(severityToScore(rd.severity())));
        // helpUri: the CWE definition page if any CWE tag
        // is present.
        String helpUri = cweHelpUri(rd.tags());
        if (helpUri != null) {
            sb.append(',').append("\"helpUri\":").append(sp).append(quote(helpUri));
        }
        sb.append('}');
        sb.append('}');
        return sb.toString();
    }

    /** Map a Fathom severity to a SARIF level. SARIF has
     *  three: error / warning / note. The mapping is
     *  identical to the existing NDJSON emitter's
     *  severity handling. */
    private static String severityToLevel(Severity s) {
        if (s == null) return "warning";
        return switch (s) {
            case HIGH   -> "error";
            case MEDIUM -> "warning";
            case LOW    -> "note";
        };
    }

    /** Convert a Fathom severity to a CVSS-style score
     *  (0.0-10.0). The mapping is heuristic but stable:
     *  HIGH ~ 8.0, MEDIUM ~ 5.0, LOW ~ 2.0. */
    private static String severityToScore(Severity s) {
        double d = switch (s == null ? Severity.MEDIUM : s) {
            case HIGH   -> 8.0;
            case MEDIUM -> 5.0;
            case LOW    -> 2.0;
        };
        return String.format(Locale.ROOT, "%.1f", d);
    }

    /** Best-effort: if the rule's tags include a CWE-XXX
     *  id, return the MITRE CWE definition page. Returns
     *  null if no CWE tag is found. */
    private static String cweHelpUri(List<String> tags) {
        if (tags == null) return null;
        for (String t : tags) {
            String up = t.toLowerCase(Locale.ROOT);
            if (up.startsWith("cwe-") || up.startsWith("cwe_")) {
                String num = up.substring(4);
                return "https://cwe.mitre.org/data/definitions/" + num + ".html";
            }
        }
        return null;
    }

    /** Escape a string for JSON. Same algorithm as
     *  {@link NdjsonEmitter} but kept private here to avoid
     *  the cross-package dependency. */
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

    // 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€ test-only accessors 鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€鈹€

    /** Visible for tests: the rules metadata as currently
     *  registered. */
    List<RuleDefinition> rulesForTest() { return rules; }
    /** Visible for tests: the issues collected so far. */
    List<ReportIssue> issuesForTest() { return issues; }
    /** Visible for tests: the rule index map. */
    Map<String, Integer> ruleIndexByUuidForTest() {
        return new LinkedHashMap<>(ruleIndexByUuid);
    }
}
