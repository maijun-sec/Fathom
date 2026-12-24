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

import java.io.IOException;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * R365 v2: extend the position-aware format-sink check to the
 * bare-printf family ({@code printf} / {@code vprintf} /
 * {@code wprintf} / {@code vwprintf}) whose format is at
 * argument 0. The R365 v1 implementation already covers
 * {@code fprintf} / {@code vfprintf} / {@code fwprintf} /
 * {@code vfwprintf} / {@code sprintf} / {@code vsprintf} /
 * {@code syslog} (format at arg 1) and
 * {@code snprintf} / {@code vsnprintf} / {@code swprintf} /
 * {@code vswprintf} / {@code snwprintf} / {@code vsnwprintf}
 * (format at arg 2). For the bare-printf family, the
 * checkFunction path fell back to the pre-R9 full-argument
 * scan, which over-fires on the Juliet CWE-134
 * {@code goodB2G} pattern {@code printf("%s\n", data)}
 * (literal format, tainted data arg).
 *
 * <p>Each test below exercises one specific family and
 * asserts the finding count for the entry function
 * ({@code bad} or {@code ok}). A non-zero count means the
 * engine fired (TP for the {@code printf(data)} bad case,
 * FP for the {@code printf("%s", data)} goodB2G case). The
 * fix is the same C-standard argument position logic the
 * R27 / R365 v1 code already used for the FILE*-accepting
 * and snprintf families; the only change is the callee
 * name list.</p>
 *
 * <p>All inputs are pure-function patterns; no Juliet
 * hardcode, no case-specific logic. The only inputs are
 * the callee name and the IR's argument list.</p>
 */
public class R365PositionAwareFormatSinkTest {

    private static final String HEADER =
            "#include <stdio.h>\n"
          + "#include <stdlib.h>\n"
          + "#include <wchar.h>\n";

    // ───────────────── TP cases (must fire) ─────────────────

    /** bare {@code printf}: tainted format at arg 0 fires. */
    @Test
    public void printfTaintedFormatFires() throws IOException {
        assertFindingCount(
                "void bad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    printf(d);\n"
              + "}\n",
                "bad",
                1);
    }

    /** {@code vprintf}: tainted format at arg 0 fires. */
    @Test
    public void vprintfTaintedFormatFires() throws IOException {
        assertFindingCount(
                "void bad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    vprintf(d, (va_list)0);\n"
              + "}\n",
                "bad",
                1);
    }

    /** bare {@code wprintf}: tainted format at arg 0 fires. */
    @Test
    public void wprintfTaintedFormatFires() throws IOException {
        assertFindingCount(
                "void bad(void) {\n"
              + "    wchar_t *d = (wchar_t *)getenv(\"FOO\");\n"
              + "    wprintf(d);\n"
              + "}\n",
                "bad",
                1);
    }

    /** {@code vwprintf}: tainted format at arg 0 fires. */
    @Test
    public void vwprintfTaintedFormatFires() throws IOException {
        assertFindingCount(
                "void bad(void) {\n"
              + "    wchar_t *d = (wchar_t *)getenv(\"FOO\");\n"
              + "    vwprintf(d, (va_list)0);\n"
              + "}\n",
                "bad",
                1);
    }

    /** regression: existing R365 v1 {@code vsnprintf} still fires
     *  (TPs must not regress when the new branch is added). */
    @Test
    public void vsnprintfTaintedFormatStillFires() throws IOException {
        assertFindingCount(
                "void bad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    char buf[100];\n"
              + "    vsnprintf(buf, 100, d, (va_list)0);\n"
              + "}\n",
                "bad",
                1);
    }

    /** regression: existing R27 {@code fprintf} still fires
     *  (TPs must not regress when the new branch is added). */
    @Test
    public void fprintfTaintedFormatStillFires() throws IOException {
        assertFindingCount(
                "void bad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    fprintf(stderr, d);\n"
              + "}\n",
                "bad",
                1);
    }

    // ───────────────── FP cases (must NOT fire) ─────────────────

    /** bare {@code printf}: literal format with tainted data arg
     *  does NOT fire (Juliet {@code goodB2G} shape). This is
     *  the R365 v2 main FP-suppression target. */
    @Test
    public void printfLiteralFormatSuppresses() throws IOException {
        assertFindingCount(
                "void ok(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    printf(\"%s\\n\", d);\n"
              + "}\n",
                "ok",
                0);
    }

    /** {@code vprintf}: literal format with tainted data arg
     *  does NOT fire. */
    @Test
    public void vprintfLiteralFormatSuppresses() throws IOException {
        assertFindingCount(
                "void ok(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    vprintf(\"%s\\n\", (va_list)0);\n"
              + "    (void)d;\n"
              + "}\n",
                "ok",
                0);
    }

    /** {@code wprintf}: literal format with tainted data arg
     *  does NOT fire. */
    @Test
    public void wprintfLiteralFormatSuppresses() throws IOException {
        assertFindingCount(
                "void ok(void) {\n"
              + "    wchar_t *d = (wchar_t *)getenv(\"FOO\");\n"
              + "    wprintf(L\"%ls\\n\", d);\n"
              + "}\n",
                "ok",
                0);
    }

    /** {@code vwprintf}: literal format with tainted data arg
     *  does NOT fire. */
    @Test
    public void vwprintfLiteralFormatSuppresses() throws IOException {
        assertFindingCount(
                "void ok(void) {\n"
              + "    wchar_t *d = (wchar_t *)getenv(\"FOO\");\n"
              + "    vwprintf(L\"%ls\\n\", (va_list)0);\n"
              + "    (void)d;\n"
              + "}\n",
                "ok",
                0);
    }

    /** regression: existing R365 v1 {@code vsnprintf} literal
     *  format still does NOT fire (FPs must not regress). */
    @Test
    public void vsnprintfLiteralFormatStillSuppresses() throws IOException {
        assertFindingCount(
                "void ok(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    char buf[100];\n"
              + "    vsnprintf(buf, 100, \"%s\\n\", (va_list)0);\n"
              + "    (void)d;\n"
              + "}\n",
                "ok",
                0);
    }

    /** regression: existing R27 {@code fprintf} literal format
     *  still does NOT fire (FPs must not regress). */
    @Test
    public void fprintfLiteralFormatStillSuppresses() throws IOException {
        assertFindingCount(
                "void ok(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    fprintf(stderr, \"%s\\n\", d);\n"
              + "}\n",
                "ok",
                0);
    }

    // ───────────────── Cross-function preservation (caller-side) ─────────

    /** Cross-function: a helper that takes tainted data and writes
     *  it via a literal-format printf must NOT cause the caller to
     *  fire. R152 already covered fprintf / sprintf; R365 v2
     *  extends the same protection to bare printf. */
    @Test
    public void printfHelperLiteralFormatDoesNotFireCaller() throws IOException {
        assertFindingCount(
                "void helper(char *data) {\n"
              + "    printf(\"%s\", data);\n"
              + "}\n"
              + "void callerBad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    helper(d);\n"
              + "}\n",
                "callerBad",
                0);
    }

    /**
     * Helper that builds a small program, runs the engine with
     * the taint-only registry, and asserts the number of findings
     * whose origin function is {@code targetFnName}.
     */
    private static void assertFindingCount(String body,
                                           String targetFnName,
                                           int expectedFindings) throws IOException {
        TacBuilder.setPreserveMemberCallNameForTU(null);
        try {
            String fullSource = HEADER + body;
            InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
            TacProgram prog = new TacBuilder().build(TacDemo.parse(fullSource));
            store.register(prog, "synthetic.cpp");

            CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
            FindingReporter reporter = new FindingReporter();
            AnalysisEngine engine = new AnalysisEngine(
                    store, reg, reporter,
                    new SymbolicInterpreter(),
                    new GlobalCallGraphBuilder(store).build());
            engine.run();

            int nFindings = 0;
            List<Finding> allFindings = reporter.findings();
            for (Finding f : allFindings) {
                if (f.function() != null
                        && targetFnName.equals(f.function().name())) {
                    nFindings++;
                }
            }
            if (nFindings != expectedFindings) {
                System.out.println("---- findings emitted (expected "
                        + expectedFindings + " for " + targetFnName
                        + ", got " + nFindings + ") ----");
                for (Finding f : allFindings) {
                    System.out.println("  " + (f.function() != null
                            ? f.function().name() : "?")
                            + ": " + f.message());
                }
            }
            assertEquals(expectedFindings, nFindings,
                    "finding count mismatch for " + targetFnName);
        } finally {
            TacBuilder.setPreserveMemberCallNameForTU(null);
        }
    }
}
