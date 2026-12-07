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
package org.fathom.reporter.format;

/**
 * SonarQube-compatible text-range span.
 *
 * <p>{@code startLine}/{@code endLine} and
 * {@code startColumn}/{@code endColumn} are all 1-based and
 * <b>inclusive</b>, aligning with SonarQube's
 * {@code sonar-issue.properties#textRange} convention. SARIF
 * (Microsoft) uses 1-based lines + 0-based columns; the JSON
 * emitter handles the column-offset conversion.</p>
 *
 * <p>A problem at line 42, columns 5-12 can be encoded as
 * {@code new TextRange(42, 42, 5, 12)} -- spanning columns
 * 5-12 (inclusive) on line 42.</p>
 */
public record TextRange(
        int startLine,
        int endLine,
        int startColumn,
        int endColumn) {

    public TextRange {
        if (startLine <= 0 || endLine < startLine) {
            throw new IllegalArgumentException(
                    "Invalid line range: " + startLine + ".." + endLine);
        }
        if (endLine == startLine && endColumn < startColumn) {
            throw new IllegalArgumentException(
                    "Invalid column range: " + startColumn + ".." + endColumn);
        }
        if (startColumn < 1) {
            throw new IllegalArgumentException(
                    "startColumn must be >= 1, got " + startColumn);
        }
    }

    /** Convenience: a single-point span (start == end, columns
     *  from {@code column} to {@code column + len - 1}). */
    public static TextRange point(int line, int column) {
        return new TextRange(line, line, column, column);
    }
}
