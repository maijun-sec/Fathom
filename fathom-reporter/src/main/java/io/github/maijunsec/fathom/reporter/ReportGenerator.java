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
package io.github.maijunsec.fathom.reporter;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.SourceLocation;

import io.github.maijunsec.fathom.reporter.format.DataFlow;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.Location;
import io.github.maijunsec.fathom.reporter.format.ReportIssue;
import io.github.maijunsec.fathom.reporter.format.RuleDefinition;
import io.github.maijunsec.fathom.reporter.format.TextRange;

/**
 * Converter from {@link Finding} (the engine's internal data
 * class) to {@link ReportIssue} (the custom report schema).
 *
 * <p>Handles two rule styles:</p>
 * <ul>
 *   <li><b>style rules</b> -- the issue location is enough;
 *       no {@link DataFlow} is attached. Examples: naming
 *       conventions, formatting issues.</li>
 *   <li><b>data-flow rules</b> -- emit one or more
 *       {@link DataFlow} entries showing the source to sink
 *       path. The current engine does not place flow steps on
 *       {@link Finding}, so v1 only fills the issue
 *       {@link Location}. v2 will read the solver's
 *       {@code PathCondition} trace and attach flow steps
 *       here.</li>
 * </ul>
 *
 * <p>Mapping from {@link Finding.Severity} to the custom
 * {@link io.github.maijunsec.fathom.reporter.format.Severity} (3 levels):</p>
 * <ul>
 *   <li>{@code CRITICAL}, {@code HIGH} -> {@code HIGH}</li>
 *   <li>{@code MEDIUM}                 -> {@code MEDIUM}</li>
 *   <li>{@code LOW},      {@code INFO} -> {@code LOW}</li>
 * </ul>
 */
public final class ReportGenerator {

    private final RuleRegistry registry;

    public ReportGenerator(RuleRegistry registry) {
        this.registry = registry;
    }

    /** Convenience: uses {@link RuleRegistry#defaults()}. */
    public ReportGenerator() {
        this(RuleRegistry.defaults());
    }

    /** Convert a single {@link Finding} to a {@link ReportIssue}. */
    public ReportIssue toReportIssue(Finding f) {
        RuleDefinition rd = registry.forKind(f.kind());
        Location issueLocation = buildIssueLocation(f);
        List<DataFlow> flows = buildDataFlows(f);
        return new ReportIssue(
                rd.id(),
                rd.description(),
                mapSeverity(f.severity()),
                f.kind() == Finding.Kind.SUSPICIOUS_PATH ? IssueType.CODE_SMELL
                        : rd.type(),
                issueLocation,
                flows);
    }

    /** Convert a list of findings, preserving order. */
    public List<ReportIssue> toReportIssues(List<Finding> findings) {
        List<ReportIssue> out = new ArrayList<>(findings.size());
        for (Finding f : findings) {
            out.add(toReportIssue(f));
        }
        return out;
    }

    // ────────────────────────── helpers ──────────────────────────

    /**
     * R5: builds the issue-location entry. The type is
     * {@code "primary"} (the {@link Finding} sits at the bug
     * point) or {@code "sink"} (the bug surfaces at a
     * sink-like dereference). A bare finding defaults to
     * {@code "primary"}.
     */
    private Location buildIssueLocation(Finding f) {
        SourceLocation src = f.location();
        if (src != null) {
            TextRange range = new TextRange(
                    src.startLine(), src.endLine(),
                    src.startColumn(), src.endColumn());
            return new Location(
                    enrichMessage(f.message(), src),
                    src.file(),
                    range,
                    Location.Type.PRIMARY);
        }
        // When no source location is available, fall back to the
        // function name (e.g. cross-TU findings where exact
        // lines were not preserved). Keep the report
        // machine-parseable instead of silently dropping the
        // issue.
        TextRange placeholder = TextRange.point(1, 1);
        return new Location(
                f.message() + " (in function " + f.function().name() + ")",
                "<unknown>",
                placeholder,
                Location.Type.PRIMARY);
    }

    private List<DataFlow> buildDataFlows(Finding f) {
        // The current Finding API carries no per-step flow
        // information. v1 returns an empty list; v2 will read
        // the PathCondition list of a SuspiciousPath and build
        // the source to sink chain.
        return List.of();
    }

    private String enrichMessage(String base, SourceLocation loc) {
        if (loc == null || loc.sourceText() == null || loc.sourceText().isBlank()) {
            return base;
        }
        // Show a single-line snippet, truncated to 80 characters.
        String snippet = loc.sourceText().replace('\n', ' ').trim();
        if (snippet.length() > 80) snippet = snippet.substring(0, 77) + "...";
        return base + "  [code: \"" + snippet + "\"]";
    }

    private static io.github.maijunsec.fathom.reporter.format.Severity mapSeverity(Finding.Severity s) {
        return switch (s) {
            case CRITICAL, HIGH -> io.github.maijunsec.fathom.reporter.format.Severity.HIGH;
            case MEDIUM         -> io.github.maijunsec.fathom.reporter.format.Severity.MEDIUM;
            case LOW, INFO      -> io.github.maijunsec.fathom.reporter.format.Severity.LOW;
        };
    }
}
