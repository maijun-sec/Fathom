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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * R131: Cwe253 fwrite tautology (`< 0` on a size_t return)
 * must be flagged as CWE-253. Before R131, the R72 fix that
 * suppressed the sign-comparison INCORRECT for
 * {@code STATUS_RETURNING} (to protect the printf family's
 * correct {@code < 0} check on signed-int returns) also
 * accidentally marked fwrite's bad() {@code if (fwrite(...)
 * < 0)} as CORRECT — because fwrite was in the
 * {@code STATUS_RETURNING} bucket. R131 splits fread /
 * fwrite / read / write / recv* / send* / writev out into
 * a new {@code RETURNS_SIZE} kind and restores the
 * INCORRECT verdict for sign-comparisons on size_t returns.
 *
 * <p>The Cwe253 baseline goes from 36 FN (char_fwrite 18 +
 * wchar_t_fwrite 18) to 0 FN. Precision 97.4 → 100, Recall
 * 94.7 → 100.</p>
 */
public class R131FwriteTest {

    private static final String SRC = ""
            + "#include <stddef.h>\n"     // size_t
            + "typedef struct _IO_FILE FILE;\n"
            + "extern FILE* stdout;\n"
            + "size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream);\n"
            + "size_t strlen(const char* s);\n"
            + "void printLine(const char* s);\n"
            + "void bad() {\n"
            + "    if (fwrite(\"string\", 1, 6, stdout) < 0) {\n"
            + "        printLine(\"fwrite failed!\");\n"
            + "    }\n"
            + "}\n"
            + "void good() {\n"
            + "    if (fwrite(\"string\", 1, 6, stdout) != 6) {\n"
            + "        printLine(\"fwrite failed!\");\n"
            + "    }\n"
            + "}\n";

    @Test
    void fwriteTautologyIsFlagged() {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(SRC)), "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.uncheckedReturnOnly(), reporter);
        engine.run();
        // bad() should be flagged exactly once with
        // CWE-253 ("Return value of fwrite is incorrectly
        // checked"); good() must NOT be flagged.
        List<Finding> findings = reporter.findings();
        assertEquals(1, findings.size(),
                "expected exactly 1 finding (bad() flagged, good() clean); got: " + findings);
        Finding f = findings.get(0);
        org.junit.jupiter.api.Assertions.assertTrue(
                f.message().contains("fwrite") && f.message().contains("CWE-253"),
                "expected CWE-253 message about fwrite, got: " + f);
        org.junit.jupiter.api.Assertions.assertTrue(
                f.function() != null && f.function().name().equals("bad"),
                "expected finding attributed to bad(); got fn=" + f.function());
    }
}
