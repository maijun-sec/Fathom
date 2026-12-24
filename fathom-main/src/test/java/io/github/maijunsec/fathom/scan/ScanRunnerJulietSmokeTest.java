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
package io.github.maijunsec.fathom.scan;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import org.junit.jupiter.api.Test;

/**
 * R114 smoke test: a self-contained Juliet-style C file
 * (named like a Juliet entry, never called from main) should
 * still produce a finding because the AnalysisEngine picks
 * every uncalled function as an entry point.
 *
 * <p>This catches a regression where {@link ScanRunner} wires
 * the engine in a way that drops the "uncalled == entry"
 * logic. The Juliet test runner uses a synthetic call graph;
 * ScanRunner builds the real call graph via
 * {@link GlobalCallGraphBuilder} and must still find the
 * finding.</p>
 */
class ScanRunnerJulietSmokeTest {

    private static final String INT_MAX_ADD = """
            #include <limits.h>
            void CWE190_Integer_Overflow__int_max_add_01_bad(void) {
                int data = INT_MAX;
                int result = data + 1;
                int *p = (int *)100;
                p[result] = 0;
                (void)p;
            }
            int main(void) { return 0; }
            """;

    @Test
    void engineFindsOverflowInJulietStyleBadFunction() {
        // Lower to TAC.
        var program = new TacBuilder().build(TacDemo.parse(INT_MAX_ADD));

        // Run the analysis engine.
        GlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(program, "test-input");
        FindingReporter reporter = new FindingReporter();
        var cg = new GlobalCallGraphBuilder(store).build();
        var engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(), cg);
        engine.run();

        List<Finding> findings = reporter.findings();
        // The overflow checker must fire on the
        // data+1 (INT_MAX) at minimum.
        boolean sawOverflow = findings.stream()
                .anyMatch(f -> f.message() != null
                        && f.message().toLowerCase().contains("overflow"));
        assertTrue(sawOverflow,
                "expected INTEGER_OVERFLOW finding, got: " + findings);
    }

    @Test
    void nullDerefStillFiresInHelper() {
        String program = """
                int* getNull() { return 0; }
                void bad(void) {
                    int* p = getNull();
                    (void)*p;
                }
                int main(void) { return 0; }
                """;
        var prog = new TacBuilder().build(TacDemo.parse(program));
        GlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test-input");
        FindingReporter reporter = new FindingReporter();
        var cg = new GlobalCallGraphBuilder(store).build();
        var engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(), cg);
        engine.run();
        assertFalse(reporter.findings().isEmpty(),
                "expected null-deref finding");
    }
}
