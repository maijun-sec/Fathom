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
package io.github.maijunsec.fathom.tac.ir;

import java.io.Serializable;
import java.util.Objects;
import java.util.Optional;

public record SourceLocation(
        String file,
        int startLine,
        int startColumn,
        int endLine,
        int endColumn,
        String sourceText) implements Serializable {

    public SourceLocation {
        Objects.requireNonNull(file, "file");
        if (startLine  < 1) throw new IllegalArgumentException("startLine must be >= 1");
        if (endLine    < 1) throw new IllegalArgumentException("endLine must be >= 1");
        if (startColumn < 1) throw new IllegalArgumentException("startColumn must be >= 1");
        if (endColumn   < 1) throw new IllegalArgumentException("endColumn must be >= 1");
        if (endLine < startLine) throw new IllegalArgumentException("endLine < startLine");
        if (endLine == startLine && endColumn < startColumn) {
            throw new IllegalArgumentException("endColumn < startColumn on same line");
        }
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append(file).append(':').append(startLine).append(':').append(startColumn);
        if (endLine != startLine || endColumn != startColumn) {
            sb.append("..").append(endLine).append(':').append(endColumn);
        }
        return sb.toString();
    }

    public String shortForm() {
        return file + ":" + startLine + ":" + startColumn;
    }

    public Optional<String> previewLine() {
        if (sourceText == null || sourceText.isBlank()) return Optional.empty();
        String trimmed = sourceText.replace('\n', ' ').trim();
        if (trimmed.length() > 80) trimmed = trimmed.substring(0, 77) + "...";
        return Optional.of(trimmed);
    }

    public static final class Builder {
        private final String file;
        private final int startLine, startColumn;
        private int endLine, endColumn;
        private String sourceText;

        public Builder(String file, int startLine, int startColumn) {
            this.file = Objects.requireNonNull(file, "file");
            this.startLine = startLine;
            this.startColumn = startColumn;
            this.endLine = startLine;
            this.endColumn = startColumn;
        }

        public Builder end(int endLine, int endColumn) {
            this.endLine = endLine;
            this.endColumn = endColumn;
            return this;
        }

        public Builder sourceText(String snippet) {
            this.sourceText = snippet;
            return this;
        }

        public SourceLocation build() {
            return new SourceLocation(file, startLine, startColumn,
                    endLine, endColumn, sourceText);
        }
    }
}
