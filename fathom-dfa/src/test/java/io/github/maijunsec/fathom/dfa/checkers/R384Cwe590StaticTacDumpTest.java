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
 * R384 (2026-08-08): verify the FreeNonHeapChecker
 * cross-function alloc-kind propagation. The
 * Juliet CWE-590 _51a/_51b family passes a
 * non-heap-allocated pointer (e.g. `static char
 * dataBuffer[100]`) from one function to another,
 * where the callee `badSink` calls `free(data)`.
 * The badSink's parameter is UNKNOWN by default
 * (R84), so the free-of-stack check does NOT
 * fire on the callee side. R384 adds a
 * caller-side hint mechanism: when a Call site
 * passes a non-heap arg, the postPass emits a
 * deferred finding against the callee's free()
 * of that param.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

class R384Cwe590StaticTacDumpTest {

    /**
     * R384 cross-file BAD case (Juliet _51a/_51b).
     * `bad()` allocates a `static char dataBuffer[100]`
     * (the TAC builder lowers this to an Alloca —
     * STACK kind) and passes the pointer to
     * `badSink(data)`, which calls `free(data)`. The
     * badSink's parameter is UNKNOWN (R84 default),
     * so the free-of-stack check does NOT fire from
     * the body. R384's postPass consumes the
     * caller-side hint and emits a finding against
     * the callee's free() call.
     */
    @Test
    void cwe590CrossFileStaticFreeFires() {
        String srcA =
                "void badSink(char *data);\n"
                + "void bad() {\n"
                + "    char *data;\n"
                + "    static char dataBuffer[100];\n"
                + "    data = dataBuffer;\n"
                + "    badSink(data);\n"
                + "}\n";
        String srcB =
                "void badSink(char *data) {\n"
                + "    free(data);\n"
                + "}\n";
        // Use a single concatenated source to mirror the
        // Juliet runner's behavior (a + b in one store).
        String concat = srcA + "\n" + srcB;
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(concat)), "test.c");
        GlobalTACStore store = s;
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(FreeNonHeapChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (var f : reporter.findings()) {
            // R308: the finding names the checker that produced it, so
            // it can be attributed to the rule. The intent of the gate
            // is unchanged - the cross-file static free must fire.
            if ("FreeNonHeap".equals(f.ruleId())) n++;
        }
        assertTrue(n >= 1,
                "R384: cross-file static + badSink must fire >=1, got " + n);
    }
}
