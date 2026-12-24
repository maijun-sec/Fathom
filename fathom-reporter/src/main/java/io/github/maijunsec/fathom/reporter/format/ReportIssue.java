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
package io.github.maijunsec.fathom.reporter.format;

import java.util.List;

/**
 * A custom report issue entry. One per detected problem.
 *
 * <p>Carries:</p>
 * <ul>
 *   <li>A stable {@code ruleId} (e.g. {@code "fathom:CWE-415"}),
 *       so downstream tools can suppress / classify issues by
 *       rule;</li>
 *   <li>Exactly one {@link Location#issueLocation} field --
 *       "where to fix", usually of type
 *       {@link Location.Type#SINK};</li>
 *   <li>Zero or more {@link DataFlow} entries explaining how
 *       a source reaches the sink (data-flow rules only --
 *       style rules leave it empty).</li>
 * </ul>
 *
 * <p>JSON form:</p>
 * <pre>
 * {
 *   "ruleId": "fathom:CWE-415",
 *   "severity": "HIGH",
 *   "type": "VULNERABILITY",
 *   "issueLocation": { "type": "sink", "filePath": "...", ... },
 *   "flows": [ { "locations": [ ... ] } ]
 * }
 * </pre>
 */
public record ReportIssue(
        String ruleId,
        String ruleDescription,
        Severity severity,
        IssueType type,
        Location issueLocation,
        List<DataFlow> flows) {

    public ReportIssue {
        if (ruleId == null || ruleId.isBlank()) {
            throw new IllegalArgumentException("ruleId is required");
        }
        if (severity == null) {
            throw new IllegalArgumentException("severity is required");
        }
        if (type == null) {
            type = IssueType.VULNERABILITY; // reasonable default
        }
        if (issueLocation == null) {
            throw new IllegalArgumentException("issueLocation is required");
        }
        if (!Location.Type.PRIMARY.equals(issueLocation.type())
                && !Location.Type.SINK.equals(issueLocation.type())) {
            // issueLocation is normally the primary bug point
            // (type="primary") or the sink where data is
            // consumed (type="sink"). Other types belong in
            // DataFlow, not in issueLocation.
            throw new IllegalArgumentException(
                    "issueLocation.type must be 'primary' or 'sink', got '"
                            + issueLocation.type() + "'");
        }
        if (flows == null || flows.isEmpty()) {
            flows = List.of();
        } else {
            flows = List.copyOf(flows);
        }
    }

    /** Convenience: an issue with no data flows (style rules). */
    public static ReportIssue style(String ruleId, String description,
                                    Severity severity,
                                    Location issueLocation) {
        return new ReportIssue(ruleId, description, severity,
                IssueType.CODE_SMELL, issueLocation, List.of());
    }

    /** Convenience: a vulnerability with a single data-flow path. */
    public static ReportIssue flowVuln(String ruleId, String description,
                                       Severity severity,
                                       Location issueLocation,
                                       DataFlow flow) {
        return new ReportIssue(ruleId, description, severity,
                IssueType.VULNERABILITY, issueLocation, List.of(flow));
    }
}
