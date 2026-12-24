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
/*
 * R383 (2026-08-08): verify the TaintChecker Assign chain
 * correctly propagates taint through the pattern
 *   call_0 = badSource(data_1);
 *   data_2 = call_0;          // Assign from Call result
 *   call_1 = sink(... data_2 ...);
 * The Juliet CWE-78 _22a + _22b pattern lowers to this
 * exact IR (bad() calls badSource() which calls recv()).
 * R383's job is to make sure the cross-file wrapper
 * alwaysTainted propagator flows through the Assign and
 * reaches the sink check.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

class R383AssignCallTaintTest {

    // R308: the finding names the checker that reported it, so it
    // carries the taint rule's id instead of the engine's backstop id
    // for a TAINT_FLOW finding without a rule id ("fathom:CWE-668").
    private static final String RULE = "Taint";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src, String ruleId) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (ruleId.equals(f.ruleId())) n++;
        }
        return n;
    }

    /**
     * R383 diagnostic: dump the per-function taint set to see
     * whether the cross-TU wrapper + Assign chain produces
     * any tainted variables. Kept for future debugging of
     * cross-TU taint propagation regressions.
     */
    @Test
    void cwe78CrossTuBadSourceExeclpDumpTaint() {
        String src =
                "char *badSource(char *data) {\n"
                + "    char buf[100];\n"
                + "    recv(0, buf, 100, 0);\n"
                + "    strcpy(data, buf);\n"
                + "    return data;\n"
                + "}\n"
                + "void bad() {\n"
                + "    char data[100];\n"
                + "    data[0] = 0;\n"
                + "    data = badSource(data);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data, 0);\n"
                + "}\n"
                + "int main() {\n"
                + "    bad();\n"
                + "    return 0;\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            n++;
            System.out.println("[R383] finding: " + f.ruleId() + " " + f.message());
        }
        assertTrue(n >= 1,
                "R383: cross-TU badSource + Assign chain must fire >=1, got " + n);
    }

    /**
     * R383: BAD case (cross-TU wrapper + Assign chain).
     * badSource() calls recv() and returns the parameter;
     * bad() calls badSource() and then passes the result
     * to execlp. The taint chain should fire.
     */
    @Test
    void cwe78CrossTuBadSourceExeclpFires() {
        String src =
                "char *badSource(char *data) {\n"
                + "    char buf[100];\n"
                + "    recv(0, buf, 100, 0);\n"
                + "    strcpy(data, buf);\n"
                + "    return data;\n"
                + "}\n"
                + "void bad() {\n"
                + "    char data[100];\n"
                + "    data[0] = 0;\n"
                + "    data = badSource(data);\n"
                + "    execlp(\"sh\", \"sh\", \"-c\", data, 0);\n"
                + "}\n";
        int n = runAndCount(src, RULE);
        assertTrue(n >= 1,
                "R383: cross-TU badSource + Assign chain must fire >=1, got " + n);
    }
}
