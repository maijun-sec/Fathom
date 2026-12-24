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
 * Top-level custom report document.
 *
 * <p>Carries the list of detected issues, plus a metadata
 * block describing every rule referenced by an issue. The
 * format deliberately omits engine-level metadata
 * ({@code engineId}, {@code engineVersion},
 * {@code generatedAt}) -- the report is a pure finding list,
 * suited for streaming processing and cross-run aggregation.</p>
 *
 * <p>JSON form:</p>
 * <pre>
 * {
 *   "issues": [
 *     { "ruleId": "fathom:CWE-415", "severity": "HIGH", ... }
 *   ],
 *   "rules": {
 *     "fathom:CWE-415": { "name": "Double Free", ... }
 *   }
 * }
 * </pre>
 *
 * <p>The {@code rules} block is recommended for any
 * non-trivial report -- it lets downstream consumers render
 * rule documentation without querying a remote rule
 * registry.</p>
 */
public record Report(
        List<ReportIssue> issues,
        List<RuleDefinition> rules) {

    public Report {
        if (issues == null) {
            issues = List.of();
        } else {
            issues = List.copyOf(issues);
        }
        if (rules == null) {
            rules = List.of();
        } else {
            rules = List.copyOf(rules);
        }
    }

    /** Convenience: an empty report (no issues, no rules). */
    public static Report empty() {
        return new Report(List.of(), List.of());
    }
}
