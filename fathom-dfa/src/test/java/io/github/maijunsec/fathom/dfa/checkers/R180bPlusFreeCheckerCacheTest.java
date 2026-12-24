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

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Test;

/**
 * R180b+ regression tests for the per-callee
 * "freed params" cache added to {@link DoubleFreeChecker}
 * and {@link UseAfterFreeChecker}. These mirror the
 * R180b fix in {@link NullPtrDereferenceChecker}: the
 * pre-R180b+ code walked every reachable callee body
 * looking for Free / free-call instructions per
 * initFunction, which was O(F × B×I) per call. R180b+
 * caches the per-callee summary once via
 * {@code computeIfAbsent}.
 */
class R180bPlusFreeCheckerCacheTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    /**
     * R180b+: a high-fan-in CWE-415 / 416 program should
     * finish in seconds. Pre-R180b+ the per-(fn, callee)
     * walk was O(F × B×I) per initFunction.
     */
    @Test
    void highFanInDoubleFreeDoesNotBlowUp() {
        StringBuilder src = new StringBuilder();
        // One sink that frees its parameter.
        src.append("void sink(int *p) { free(p); }\n");
        // 200 callers, each passing a freshly-allocated
        // pointer to the sink then freeing it again.
        for (int i = 0; i < 200; i++) {
            src.append("void caller").append(i).append("() {\n")
               .append("    int *p = (int*)malloc(4);\n")
               .append("    sink(p);\n")
               .append("    free(p);\n")
               .append("}\n");
        }
        GlobalTACStore store = storeOf(src.toString());
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter);
        long t0 = System.nanoTime();
        engine.run();
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        assertTrue(elapsedMs < 30_000L,
                "R180b+ cache must keep CWE-415/416 high-fan-in under 30s, was "
                        + elapsedMs + "ms");
        assertNotNull(reporter);
    }

    /**
     * R180b+: a CWE-416 use-after-free Juliet-style pattern
     * with many helpers should still finish. Pre-R180b+ the
     * UseAfterFreeChecker.buildInterProcFreesMap did an
     * O(F × B×I) walk per initFunction.
     */
    @Test
    void useAfterFreeCrossFunctionRunsCleanly() {
        String src = "void printLine(const char* s) { }\n"
                   + "void badSink(int *p) {\n"
                   + "    free(p);\n"
                   + "    *p;\n"
                   + "}\n"
                   + "void bad() {\n"
                   + "    int *p = (int*)malloc(4);\n"
                   + "    badSink(p);\n"
                   + "}\n"
                   + "void good() {\n"
                   + "    int *p = (int*)malloc(4);\n"
                   + "    free(p);\n"
                   + "    *p;\n"
                   + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter);
        engine.run();
        assertNotNull(reporter);
    }
}
