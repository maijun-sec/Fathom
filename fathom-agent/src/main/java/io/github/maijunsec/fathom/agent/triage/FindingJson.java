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
package io.github.maijunsec.fathom.agent.triage;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

import java.util.Objects;

/**
 * Wire-friendly subset of {@link Finding}. Captures only the
 * fields that survive JSON serialisation — suffices for stdin /
 * file input to the CLI and for embedding the suspect finding in
 * the LLM user prompt.
 *
 * <p>Json shape:</p>
 * <pre>
 * {
 *   "kind":         "BUFFER_OVERFLOW",
 *   "severity":     "HIGH",
 *   "message":      "Array access provably out of bounds",
 *   "functionName": "main",
 *   "instruction":  "ArrayLoad $t1, p, i",
 *   "file":         "src/foo.c",
 *   "startLine":    12,
 *   "startColumn":  5,
 *   "endLine":      12,
 *   "endColumn":    16,
 *   "sourcePreview":"int x = a[10];",
 *   "counterexample":"index=10, size=4"
 * }
 * </pre>
 */
public final class FindingJson {

    public String kind;
    public String severity;
    public String message;
    public String functionName;
    public String instruction;
    public String file;
    public int startLine;
    public int startColumn;
    public int endLine;
    public int endColumn;
    public String sourcePreview;
    public String counterexample;

    public FindingJson() {}

    /**
     * Convert to a {@link Finding} with function / atInstruction left
     * null. The internal IR fields cannot be reconstructed from the
     * wire — callers needing them should pass a {@link Finding}
     * directly into {@link FindingTriager#triage(Finding)}.
     */
    public Finding toFinding() {
        SourceLocation loc = null;
        if (file != null && !file.isBlank()
                && startLine > 0 && startColumn > 0) {
            int el = endLine   > 0 ? endLine   : startLine;
            int ec = endColumn > 0 ? endColumn : startColumn;
            loc = new SourceLocation.Builder(file, startLine, startColumn)
                    .end(el, ec)
                    .sourceText(sourcePreview == null ? "" : sourcePreview)
                    .build();
        }
        return new Finding(
                Finding.Kind.valueOf(Objects.requireNonNull(kind, "kind")),
                Finding.Severity.valueOf(Objects.requireNonNull(severity, "severity")),
                message == null ? "" : message,
                null,
                null,
                loc,
                counterexample);
    }

    /** Render as a human-readable text block — used in error messages. */
    public String render() {
        StringBuilder sb = new StringBuilder();
        sb.append(kind).append(' ').append(severity).append(": ").append(message).append('\n');
        if (functionName != null) {
            sb.append("  in function: ").append(functionName).append('\n');
        }
        if (file != null) {
            sb.append("  at ").append(file)
              .append(':').append(startLine).append(':').append(startColumn).append('\n');
        }
        if (sourcePreview != null) {
            sb.append("  code: ").append(sourcePreview).append('\n');
        }
        if (counterexample != null) {
            sb.append("  Z3 model: ").append(counterexample).append('\n');
        }
        return sb.toString();
    }
}
