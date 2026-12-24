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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R152: format-aware fallback exposure. R151 step 3 introduced
 * a fallback exposure that registers a SinkExposure for every
 * parameter of a function whose body contains a sink call but
 * no argument strictly traces back to a parameter. The original
 * implementation over-fires on format-family sinks (printf /
 * fprintf / sprintf / snprintf / ...): a function like
 * <pre>
 *     void helper(char *data) {
 *         fprintf(stdout, "%s", "literal");
 *     }
 * </pre>
 * would receive a SinkExposure(0, "fprintf") for the {@code data}
 * parameter, even though the function never actually consumes
 * {@code data} as a format string. When the caller writes
 * {@code helper(tainted)}, the postPass R5 emission loop emits
 * a Cwe134 false positive.
 *
 * <p>The R152 fix restricts the fallback to the format position
 * for format-family sinks, mirroring the R30 strict-path fix.
 * If the format argument is a literal (does not trace to any
 * param), no fallback is registered. Non-format-family sinks
 * (exec*, system, fopen, popen, ...) keep the original
 * "all params" behaviour, which is correct because their
 * first argument is the direct sink input.</p>
 *
 * <p>This test exercises four patterns through the full engine
 * run, using the taint-only registry, and asserts the finding
 * count for the {@code callerBad} function (which is what the
 * cross-function chain would emit a finding in if the helper
 * is incorrectly classified as a sink-bearing wrapper).</p>
 *
 * <p>The engine-level test is necessary because the
 * {@code exposureByName} static map is cleared by
 * {@link io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker#postPass}; the
 * fix's only externally visible side effect is "fewer findings
 * emitted", which is what we check.</p>
 */
public class R152FormatAwareFallbackTest {

    private static final String HEADER =
            "#include <stdio.h>\n"
          + "#include <stdlib.h>\n";

    @Test
    public void formatFamilyWithLiteralFormatArgEmitsNoFinding() throws IOException {
        // helper(data) body: fprintf(stdout, "%s", "literal") — the
        // format arg is a literal, data is unused. Without R152
        // (with R151 step 3 only), SinkExposure(0, "fprintf") would
        // be registered, causing a Cwe134 FP when callerBad passes
        // a tainted data arg. With R152, no exposure, no finding.
        //
        // callerBad calls getenv() directly so the data arg is
        // genuinely tainted at the call site (avoids needing
        // cross-function passthrough taint through badSource).
        assertFindingCount(
                "void helper(char *data) {\n"
              + "    fprintf(stdout, \"%s\", \"literal\");\n"
              + "    (void)data;\n"
              + "}\n"
              + "void callerBad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    helper(d);\n"
              + "}\n",
                "callerBad",
                0);
    }

    @Test
    public void formatFamilyWithFormatArgTracingToParamEmitsFinding() throws IOException {
        // helper(data) body: fprintf(stdout, data, "literal") — the
        // format arg traces to param 0. R152's format-position
        // check finds the trace and registers SinkExposure(0,
        // "fprintf"). When callerBad passes a tainted arg, postPass
        // emits the finding (TP for Cwe134).
        assertFindingCount(
                "void helper(char *data) {\n"
              + "    fprintf(stdout, data, \"literal\");\n"
              + "}\n"
              + "void callerBad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    helper(d);\n"
              + "}\n",
                "callerBad",
                1);
    }

    @Test
    public void nonFormatFamilySinkStillEmitsFinding() throws IOException {
        // helper(data) body: system("literal") — data is unused, but
        // the system() call does not have a "format position". R152
        // keeps the original R151 step 3 behaviour for non-format
        // sinks: register every param. The finding here is a TP
        // for Cwe78 (command injection).
        assertFindingCount(
                "void helper(char *data) {\n"
              + "    system(\"literal\");\n"
              + "    (void)data;\n"
              + "}\n"
              + "void callerBad(void) {\n"
              + "    char *d = getenv(\"FOO\");\n"
              + "    helper(d);\n"
              + "}\n",
                "callerBad",
                1);
    }

    @Test
    public void sprintfWithLiteralFormatEmitsNoFinding() throws IOException {
        // sprintf family — R152 should also gate. Format pos for
        // sprintf is arg 1 (after the buf). A literal at arg 1
        // means no exposure registered. Without R152, the fallback
        // would have registered the 1 param of the function.
        assertFindingCount(
                "void helper(char *data) {\n"
              + "    char buf[100];\n"
              + "    sprintf(buf, \"%s\", \"literal\");\n"
              + "    (void)data;\n"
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
                // Diagnostic dump on failure.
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
