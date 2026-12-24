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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R138: LoopBoundArrayAccessChecker unit tests. The check
 * fires when an array access (GEP / ArrayLoad / ArrayStore)
 * uses a canonical for-loop induction variable as its
 * index. Locks in three cases:
 * <ol>
 *   <li>canonical for-loop with array access using the
 *       induction var — flagged.</li>
 *   <li>non-canonical for-loop (no init / step) — not
 *       flagged (the side-table doesn't have an
 *       induction var to match against).</li>
 *   <li>array access with a non-induction index — not
 *       flagged.</li>
 * </ol>
 */
public class LoopBoundArrayAccessCheckerTest {

    private static List<Finding> run(String src) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.of(LoopBoundArrayAccessChecker.class),
                reporter);
        engine.run();
        return reporter.findings();
    }

    @Test
    void canonicalForWithArrayAccessIsFlagged() {
        String src = ""
                + "void f(int* buf) {\n"
                + "    for (int i = 0; i < 10; i++) {\n"
                + "        buf[i] = 0;\n"
                + "    }\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(1, findings.size(),
                "expected 1 LOOP_BOUND finding; got " + findings);
        Finding f = findings.get(0);
        assertTrue(f.message().contains("CWE-121"),
                "expected CWE-121 message; got: " + f);
    }

    @Test
    void nonCanonicalForIsNotFlagged() {
        // for (;;) — no init / step. LoopInfo records
        // isCanonical=false, no induction var. The
        // array access `buf[i]` is not flagged
        // because the check looks for the canonical
        // induction var name.
        String src = ""
                + "void f(int* buf, int n) {\n"
                + "    for (int i = 0; ; ) {\n"
                + "        buf[i] = 0;\n"
                + "        if (i >= n) break;\n"
                + "    }\n"
                + "}\n";
        List<Finding> findings = run(src);
        // The canonical-for detector requires init +
        // cond + step, so this `for (;;)` is
        // non-canonical. The checker fires only on
        // canonical induction vars.
        assertEquals(0, findings.size(),
                "expected 0 findings (non-canonical for); got: " + findings);
    }

    @Test
    void arrayAccessWithNonInductionIndexIsNotFlagged() {
        // `buf[k]` where `k` is a parameter, not a
        // loop induction var. Should not fire.
        String src = ""
                + "void f(int* buf, int k) {\n"
                + "    for (int i = 0; i < 10; i++) {\n"
                + "        buf[k] = 0;\n"
                + "    }\n"
                + "}\n";
        List<Finding> findings = run(src);
        assertEquals(0, findings.size(),
                "expected 0 findings (k is not the induction var); got: " + findings);
    }
}
