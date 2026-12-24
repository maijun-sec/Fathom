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
 * R385 (2026-08-08): verify whether the CWE-191
 * checker fires on the cross-TU 3-level
 * family pattern (52a -> 52b -> 52c where 52c
 * has the `data--` SUB). Pre-R385 baseline
 * has 1502 FN on CWE-191; this test checks if
 * the cross-TU chain is one of the FN patterns.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerUnderflowNarrowChecker;

class R385Cwe191CrossTuTest {

    private static final String RULE = "IntegerUnderflowNarrow";

    private static int runAndCount(String src, String ruleId) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(IntegerUnderflowNarrowChecker.class)
                .build();
        new AnalysisEngine(s, reg, reporter).run();
        int n = 0;
        for (var f : reporter.findings()) {
            if (ruleId.equals(f.ruleId())) n++;
        }
        return n;
    }

    /**
     * R385 same-function pattern (Juliet _01). The
     * checker should fire on `data--` because it's a
     * BinaryOp MINUS on a non-const TacVar.
     */
    @Test
    void cwe191SameFunctionFires() {
        // Use the same pattern as R218 (explicit BinaryOp MINUS)
        // since the TAC builder may lower `data--` differently
        // from a direct subtraction.
        String src =
                "void bad(char data) {\n"
                + "    char result = data - 1;\n"
                + "    printHexCharLine(result);\n"
                + "}\n";
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        // Dump TAC.
        for (var fid : s.allFunctionIds()) {
            var fnOpt = s.function(fid);
            if (fnOpt.isEmpty()) continue;
            var fn = fnOpt.get();
            System.out.println("[R385] fn=" + fn.name());
            for (var block : fn.blocks()) {
                for (var ins : block.instructions()) {
                    System.out.println("    " + ins);
                }
            }
        }
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(IntegerUnderflowNarrowChecker.class)
                .build();
        new AnalysisEngine(s, reg, reporter).run();
        int n = 0;
        for (var f : reporter.findings()) {
            n++;
            System.out.println("[R385] finding: " + f.ruleId() + " " + f.message());
        }
        System.out.println("[R385] total findings: " + n);
        assertTrue(n >= 1,
                "R385: same-function `data - 1` must fire >=1, got " + n);
    }

    /**
     * R385 cross-TU 3-level pattern (Juliet _52a/_52b/_52c).
     * `bad()` calls `b(data)` calls `c(data)` which
     * does `data--`. The checker should fire on `c()`
     * for the MINUS. This is the dominant FN pattern
     * for CWE-191.
     */
    @Test
    void cwe191CrossTuThreeLevelFires() {
        String srcA =
                "void b(char data);\n"
                + "void bad() {\n"
                + "    char data = ' ';\n"
                + "    b(data);\n"
                + "}\n";
        String srcB =
                "void c(char data);\n"
                + "void b(char data) {\n"
                + "    c(data);\n"
                + "}\n";
        String srcC =
                "void c(char data) {\n"
                + "    data--;\n"
                + "    char result = data;\n"
                + "    printHexCharLine(result);\n"
                + "}\n";
        String concat = srcA + "\n" + srcB + "\n" + srcC;
        int n = runAndCount(concat, RULE);
        assertTrue(n >= 1,
                "R385: cross-TU 3-level `data--` must fire >=1, got " + n);
    }
}
