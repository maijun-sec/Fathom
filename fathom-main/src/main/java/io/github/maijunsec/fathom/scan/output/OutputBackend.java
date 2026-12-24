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

import java.util.List;

import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.reporter.format.IssueType;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.scan.ScanConfig;

/**
 * Strategy interface for emitting a scan report. R122
 * abstracts over the two supported back-ends (NDJSON /
 * aggregate JSON / SARIF) so {@link io.github.maijunsec.fathom.scan.ScanRunner}
 * can pick the right one without knowing its concrete
 * class.
 *
 * <h2>Lifecycle</h2>
 * <p>An instance is single-shot: construct it with the
 * destination, call {@link #registerRule} zero-or-more times
 * to seed the rule catalogue, call {@link #emit} for every
 * finding (or {@link #emitFromReporter} to drain a
 * {@link FindingReporter}), then {@link #close()} to flush
 * and release the underlying writer.</p>
 *
 * <p>The interface deliberately keeps the registration API
 * loose ({@code String}-based) so back-ends that don't care
 * about a particular metadata field can ignore it. The
 * NDJSON / aggregate-JSON path (R113) treats it as
 * informational; SARIF (R122) maps it into the
 * {@code tool.driver.rules[]} table.</p>
 *
 * <h2>Threading</h2>
 * <p>Implementations are expected to be thread-safe for
 * concurrent {@code emit} calls. The R113 {@link NdjsonEmitter}
 * uses a per-instance monitor; SARIF does the same. Back-ends
 * that buffer in memory (aggregate JSON) must document the
 * memory bound.</p>
 */
public interface OutputBackend extends AutoCloseable {

    /**
     * Register a rule so the report includes its metadata.
     * Safe to call multiple times for the same rule id;
     * subsequent calls are no-ops.
     *
     * @param ruleUuid         the rule's stable UUID (R113 contract)
     * @param ruleName         the rule's UPPER_SNAKE_CASE name
     * @param description      human-readable description
     * @param severity         the rule's default severity
     * @param type             issue category (vulnerability / code smell / ...)
     * @param tags             free-form tags (CWE ids, security tags, etc.)
     */
    void registerRule(String ruleUuid,
                      String ruleName,
                      String description,
                      Severity severity,
                      IssueType type,
                      List<String> tags);

    /**
     * Append one finding. Implementations must accept null /
     * empty {@code flows} gracefully (style rules don't
     * produce a data-flow path).
     */
    void emit(io.github.maijunsec.fathom.reporter.format.ReportIssue issue);

    /**
     * Convenience: drain a {@link FindingReporter} and emit
     * every finding. The conversion is back-end-specific; the
     * NDJSON path uses {@link FindingReporter#findings()}.
     */
    void emitFromReporter(FindingReporter reporter, ScanConfig cfg);

    /** Total findings emitted so far. */
    long findingCount();

    /**
     * Record how much of the scan actually ran.
     *
     * <p>The back-end carries it into the report, so a report with no
     * findings is not read as "the code is clean" when the truth is
     * that the analysis was cut short. A back-end that has nowhere to
     * put it may ignore it.</p>
     *
     * @param completeness what the scan did and did not do
     */
    default void setCompleteness(io.github.maijunsec.fathom.reporter.ScanCompleteness completeness) { }

    /** Flush and close. After close() the back-end is unusable. */
    @Override
    void close();
}
