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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowProductionChecker;

/**
 * R460-24 (2026-08-12): production migration of
 * the R460 integer-overflow checker.
 *
 * <p>Tests verify that the production
 * {@link IntegerOverflowProductionChecker}
 * correctly fires on CWE-190 / CWE-191 patterns
 * and emits findings with the production rule
 * ids.</p>
 */
public class R46024IntegerOverflowProductionTest {

    private static GlobalTACStore storeOf(String src) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(prog, "test.c");
        new GlobalCallGraphBuilder(s).build();
        return s;
    }

    @Test
    void checkerHasCorrectId() {
        IntegerOverflowProductionChecker c =
                new IntegerOverflowProductionChecker();
        assertEquals("IntegerOverflowProduction", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    @Test
    void ruleIdsAreProduction() {
        // The rule ids must be the production ones,
        // NOT the shadow ids.
        assertEquals("IntegerOverflowOverflow",
                IntegerOverflowProductionChecker.RULE_ID_OVERFLOW);
        assertEquals("IntegerOverflowUnderflow",
                IntegerOverflowProductionChecker.RULE_ID_UNDERFLOW);
    }

    @Test
    void intMaxPlusOneFiresOverflow() throws Exception {
        // Classic CWE-190: INT_MAX + 1 = overflow.
        String src = "void bad() {\n"
                + "    int a = 2147483647;\n"  // INT_MAX
                + "    int b = a + 1;\n"        // overflow
                + "    printIntLine(b);\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(IntegerOverflowProductionChecker.class)
                .build();
        new AnalysisEngine(store, r, reporter).run();
        int cwe190 = 0;
        int cwe191 = 0;
        for (Finding f : reporter.findings()) {
            if (IntegerOverflowProductionChecker.RULE_ID_OVERFLOW
                    .equals(f.ruleId())) cwe190++;
            else if (IntegerOverflowProductionChecker.RULE_ID_UNDERFLOW
                    .equals(f.ruleId())) cwe191++;
        }
        assertTrue(cwe190 >= 1,
                "expected at least 1 CWE-190 production finding; got "
                        + cwe190);
        assertEquals(0, cwe191,
                "should not fire CWE-191 for INT_MAX+1; got " + cwe191);
    }

    @Test
    void intMinMinusOneFiresUnderflow() throws Exception {
        // Classic CWE-191: INT_MIN - 1 = underflow.
        String src = "void bad() {\n"
                + "    int a = -2147483648;\n"  // INT_MIN
                + "    int b = a - 1;\n"        // underflow
                + "    printIntLine(b);\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(IntegerOverflowProductionChecker.class)
                .build();
        new AnalysisEngine(store, r, reporter).run();
        int cwe191 = 0;
        for (Finding f : reporter.findings()) {
            if (IntegerOverflowProductionChecker.RULE_ID_UNDERFLOW
                    .equals(f.ruleId())) cwe191++;
        }
        assertTrue(cwe191 >= 1,
                "expected at least 1 CWE-191 production finding; got "
                        + cwe191);
    }

    @Test
    void normalArithmeticNoFinding() throws Exception {
        // No overflow: 5 + 1 = 6. Should produce 0
        // findings.
        String src = "void good() {\n"
                + "    int a = 5;\n"
                + "    int b = a + 1;\n"
                + "    printIntLine(b);\n"
                + "}\n";
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(IntegerOverflowProductionChecker.class)
                .build();
        new AnalysisEngine(store, r, reporter).run();
        assertEquals(0, reporter.size(),
                "no overflow → no findings; got "
                        + reporter.size() + " findings");
    }
}
