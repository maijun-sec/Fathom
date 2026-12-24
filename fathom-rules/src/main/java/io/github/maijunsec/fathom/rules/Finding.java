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
package io.github.maijunsec.fathom.rules;

/**
 * Shared enums for the issue model used by both the data-flow
 * engine ({@code fathom-dfa}) and the AST rule executors
 * ({@code fathom-parser}). Lives in {@code fathom-rules} so
 * neither engine has to depend on the other. The values are
 * stable across both engines; a finding emitted by either
 * can be attributed to the same CWE / standard by
 * {@code ruleId}.
 *
 * <p>The full finding record (with the {@code TacFunction} /
 * {@code TacInstruction} / {@code SourceLocation} for source
 * attribution) is {@code io.github.maijunsec.fathom.reporter.Finding},
 * whose enums are aliases for the ones in this class. The
 * reporter ({@code fathom-reporter}) and the engine share
 * the same enum vocabulary through this class.</p>
 */
public final class Finding {
    private Finding() {}

    public enum Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

    public enum Kind { TAINT_FLOW, BUFFER_OVERFLOW, MEMORY_LEAK,
        USE_AFTER_FREE, DOUBLE_FREE, NULL_DEREFERENCE, UNINITIALISED_READ,
        INTEGER_OVERFLOW, DIVISION_BY_ZERO, SUSPICIOUS_PATH,
        DANGEROUS_FUNCTION, OBSOLETE_FUNCTION, MISSING_DEFAULT_CASE,
        OMITTED_BREAK, INFINITE_LOOP, UNCHECKED_MALLOC, STYLE_RULE,
        // R117: code-quality checkers (DEADCODE / UNREACHABLE /
        // INFINITE_LOOP / UNUSED_VALUE / USELESS_CALL / NO_EFFECT).
        DEADCODE, UNREACHABLE, UNUSED_VALUE, NO_EFFECT, USELESS_CALL,
        // R118-1: SIZEOF_MISMATCH (CWE-467).
        SIZEOF_MISMATCH,
        // R118-2: BAD_ALLOC_STRLEN (CWE-131/467).
        BAD_ALLOC_STRLEN,
        // R167: format string (CWE-134).
        FORMAT_STRING }
}
