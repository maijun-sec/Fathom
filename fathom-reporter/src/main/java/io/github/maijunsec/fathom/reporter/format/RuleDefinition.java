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
 * Human-readable metadata for a single rule. The
 * {@code ReportGenerator} emits one of these for every
 * distinct ruleId that appears in the issue stream, so
 * downstream consumers can render rule documentation without
 * querying a remote registry.
 *
 * <p>JSON form:</p>
 * <pre>
 * {
 *   "id": "fathom:CWE-415",
 *   "name": "Double Free",
 *   "description": "Memory pointed to by 'p' is freed more than once.",
 *   "severity": "CRITICAL",
 *   "type": "VULNERABILITY",
 *   "tags": ["cwe", "cwe-415", "memory", "reliability"]
 * }
 * </pre>
 */
public record RuleDefinition(
        String id,
        String name,
        String description,
        Severity severity,
        IssueType type,
        List<String> tags) {

    public RuleDefinition {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("id is required");
        }
        if (severity == null) {
            throw new IllegalArgumentException("severity is required");
        }
        if (type == null) {
            type = IssueType.VULNERABILITY;
        }
        if (tags == null) {
            tags = List.of();
        } else {
            tags = List.copyOf(tags);
        }
    }
}
