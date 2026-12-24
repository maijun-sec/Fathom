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

/**
 * Three-level severity for {@link ReportIssue}.
 *
 * <p>The custom report format deliberately avoids the
 * five-level scale some tools use (BLOCKER/CRITICAL/MAJOR/MINOR/INFO),
 * to stay independent of any third-party schema. These
 * three levels map cleanly onto the internal
 * {@code Finding.Severity}:</p>
 *
 * <ul>
 *   <li>{@code HIGH}   <- {@code Finding.Severity.CRITICAL},
 *       {@code Finding.Severity.HIGH}</li>
 *   <li>{@code MEDIUM} <- {@code Finding.Severity.MEDIUM}</li>
 *   <li>{@code LOW}    <- {@code Finding.Severity.LOW},
 *       {@code Finding.Severity.INFO}</li>
 * </ul>
 *
 * <p>INFO findings are demoted to LOW, because the report
 * format does not distinguish "informational" from
 * "low-priority" -- consumers can still filter by rule type
 * (e.g. {@link IssueType#CODE_SMELL}) to suppress noise.</p>
 */
public enum Severity {
    HIGH,
    MEDIUM,
    LOW
}
