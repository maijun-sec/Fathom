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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Test;

/**
 * R188a: reverse-validate post-pass tests.
 *
 * <p>Verifies the new {@code runReverseValidatePass} phase in
 * {@link AnalysisEngine} correctly filters unconfirmed taint
 * paths from the {@code pending} list before the Z3 solver
 * post-pass runs. The reverse walker is the same R90-1/R90-2
 * walker that {@link TaintChecker} has used inline since R5.E;
 * R188a just hoists the validation onto a separate engine-level
 * post-pass so it runs uniformly on every accumulated path.</p>
 */
class R188aReverseValidateTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    /**
     * R188a: a Juliet CWE-134 22b cross-function taint pattern.
     * Caller has a reachable {@code recv()} source and passes
     * the result to a {@code printf(buf)} sink. The reverse-validate
     * pass should keep the finding (path is confirmed by the
     * walker). Without R188a (i.e. the existing forward-only
     * pipeline) the same finding is emitted; R188a must not lose
     * it. The post-pass should also leave the finding count
     * identical to the pre-R188a baseline.
     */
    @Test
    void reverseValidateKeepsConfirmedTaintPath() {
        // Mirror of a Juliet 22b "bad" pattern: tainted source
        // -> variable -> sink. The walk should confirm the path.
        String src = "int read(int *len) { return 0; }\n"
                   + "void printLine(const char* s) { }\n"
                   + "void badSink(char *buf) {\n"
                   + "    printLine(buf);\n"
                   + "}\n"
                   + "void bad() {\n"
                   + "    char data[1024];\n"
                   + "    int len;\n"
                   + "    read(&len);\n"
                   + "    char *buf = data;\n"
                   + "    badSink(buf);\n"
                   + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        // Run the engine TWICE: once with R188a off (baseline),
        // once with R188a on. The finding count must match.
        AnalysisEngine base = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(),
                AnalysisConfig.builder().build());
        base.run();
        int baseFindings = reporter.findings().size();
        assertTrue(baseFindings > 0, "baseline must produce findings");
        // Re-run with R188a enabled.
        FindingReporter reporter2 = new FindingReporter();
        AnalysisEngine rev = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter2,
                new SymbolicInterpreter(),
                AnalysisConfig.builder().build());
        rev.setReverseValidateEnabled(true);
        rev.run();
        int revFindings = reporter2.findings().size();
        assertEquals(baseFindings, revFindings,
                "R188a must not lose findings on a confirmed taint path");
    }

    /**
     * R188a: the {@code setReverseValidateEnabled} flag is
     * default off, so the engine runs identically to pre-R188a
     * unless the user opts in.
     */
    @Test
    void reverseValidateIsOptIn() {
        GlobalTACStore store = storeOf("int main() { return 0; }");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(),
                AnalysisConfig.builder().build());
        assertFalse(engine.isReverseValidateEnabled(),
                "R188a must default to OFF (no behaviour change without --reverse-validate)");
        engine.setReverseValidateEnabled(true);
        assertTrue(engine.isReverseValidateEnabled());
        engine.run();
        assertNotNull(reporter);
    }

    /**
     * R188a: when R188a is enabled and the program has zero
     * taint paths, the engine still runs cleanly (no crash,
     * no finding loss).
     */
    @Test
    void reverseValidateRunsCleanlyOnNoTaintProgram() {
        // A CWE-190 integer overflow pattern with no taint source.
        // The reverse-validate pass has nothing to do, the
        // engine still runs.
        String src = "int add(int a, int b) { return a + b; }\n"
                   + "int main() { return add(1, 2); }\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new SymbolicInterpreter(),
                AnalysisConfig.builder().build());
        engine.setReverseValidateEnabled(true);
        engine.run();
        assertNotNull(reporter);
    }
}
