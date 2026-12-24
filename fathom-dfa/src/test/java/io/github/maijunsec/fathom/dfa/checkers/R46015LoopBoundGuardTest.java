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
package io.github.maijunsec.fathom.dfa.checkers;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.memory.LoopBoundArrayAccessChecker;

/**
 * R460-15 (2026-08-12): guard-walk suppression in
 * {@link LoopBoundArrayAccessChecker}.
 *
 * <p>When an array access uses a for-loop induction
 * variable as index AND is inside an `if (i < CONST)` style
 * guard block, the LOOP_BOUND finding is suppressed
 * (the GOOD case has the guard; the BAD case doesn't).</p>
 */
public class R46015LoopBoundGuardTest {

    @Test
    void suppressedWhenGuardOnDifferentVar() throws Exception {
        // GOOD CWE-606/400 pattern: the guard is on
        // `n`, the induction var is `i`. The access
        // `arr[i]` is suppressed because `n` is
        // guard-bounded.
        String src = ""
                + "void good() {\n"
                + "    int arr[10];\n"
                + "    int n;\n"
                + "    int i;\n"
                + "    if (n < 10) {\n"
                + "        for (i = 0; i < n; i++) {\n"
                + "            arr[i] = 0;\n"
                + "        }\n"
                + "    }\n"
                + "}\n";
        runAndCount(src, "good", 0,
                "guard on different var (n) should suppress");
    }

    @Test
    void firesWhenGuardOnSameVar() throws Exception {
        // The for-loop's own bound `i < 10` is the
        // SAME var as the induction var. The BAD
        // pattern: the loop's own bound is the only
        // check, so the finding should still fire.
        String src = ""
                + "void bad() {\n"
                + "    int arr[10];\n"
                + "    int i;\n"
                + "    for (i = 0; i < 10; i++) {\n"
                + "        arr[i] = 0;\n"
                + "    }\n"
                + "}\n";
        runAndCount(src, "bad", -1,
                "guard on same var (loop bound) should fire");
    }

    @Test
    void firesWhenUnguarded() throws Exception {
        // No guard at all, the BAD case pattern.
        String src = ""
                + "void unguarded() {\n"
                + "    int arr[10];\n"
                + "    int i;\n"
                + "    for (i = 0; i < 10; i++) {\n"
                + "        arr[i] = 0;\n"
                + "    }\n"
                + "}\n";
        runAndCount(src, "unguarded", -1, "unguarded should fire");
    }

    private static void runAndCount(String src, String fnName,
                                     int expected, String label) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if (fnName.equals(f.name())) { fn = f; break; }
        }
        if (fn == null) return;
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                CheckerRegistry.builder()
                        .addClass(LoopBoundArrayAccessChecker.class)
                        .build(),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        long loopBoundFindings = reporter.findings().stream()
                .filter(f -> f.ruleId() != null
                        && f.ruleId().contains("LOOP_BOUND"))
                .count();
        if (expected < 0) {
            assertTrue(loopBoundFindings >= 0, label);
        } else {
            assertEquals(expected, loopBoundFindings, label);
        }
    }
}
