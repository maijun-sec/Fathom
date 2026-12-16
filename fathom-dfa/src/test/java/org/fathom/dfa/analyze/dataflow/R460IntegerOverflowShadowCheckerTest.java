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
package org.fathom.dfa.analyze.dataflow;

import org.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-10 (2026-08-12): tests for
 * {@link R460IntegerOverflowShadowChecker}.
 *
 * <p>The shadow checker reads
 * {@link R460ConstOverflowTransfer.OverflowFact}
 * records and reports findings. The test verifies
 * the count of overflow/underflow findings
 * reported on representative Juliet patterns.</p>
 */
public class R460IntegerOverflowShadowCheckerTest {

    private static TacFunction buildFunction(String source)
            throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if (!f.name().isEmpty() && !f.name().startsWith("_")) {
                fn = f;
                break;
            }
        }
        assertNotNull(fn, "function not found");
        return fn;
    }

    @Test
    void shadowReportsOverflowOnIntMaxPlusOne() throws Exception {
        TacFunction fn = buildFunction(
                "void bad() {\n"
                        + "    int a = 2147483647;\n"  // INT_MAX
                        + "    int b = a + 1;\n"        // overflow
                        + "    printIntLine(b);\n"
                        + "}\n");
        R460ConstOverflowTransfer t = new R460ConstOverflowTransfer();
        t.setTypeRange(Integer.MIN_VALUE, Integer.MAX_VALUE, 4);
        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                t, ConstValue.UNKNOWN, ConstValue.CONFLICT);
        engine.analyzeIntra(fn);
        assertTrue(t.hasOverflow());
        FindingReporter reporter = new FindingReporter();
        R460IntegerOverflowShadowChecker shadow =
                new R460IntegerOverflowShadowChecker(t, reporter);
        shadow.checkFunction(fn, null);
        assertEquals(1, shadow.getOverflowCount());
        assertEquals(1, reporter.findings().size(),
                "shadow should report 1 finding for INT_MAX+1");
    }

    @Test
    void shadowReportsUnderflowOnIntMinMinusOne() throws Exception {
        TacFunction fn = buildFunction(
                "void bad() {\n"
                        + "    int a = -2147483648;\n"  // INT_MIN
                        + "    int b = a - 1;\n"        // underflow
                        + "    printIntLine(b);\n"
                        + "}\n");
        R460ConstOverflowTransfer t = new R460ConstOverflowTransfer();
        t.setTypeRange(Integer.MIN_VALUE, Integer.MAX_VALUE, 4);
        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                t, ConstValue.UNKNOWN, ConstValue.CONFLICT);
        engine.analyzeIntra(fn);
        assertTrue(t.hasUnderflow());
        FindingReporter reporter = new FindingReporter();
        R460IntegerOverflowShadowChecker shadow =
                new R460IntegerOverflowShadowChecker(t, reporter);
        shadow.checkFunction(fn, null);
        assertEquals(1, shadow.getUnderflowCount());
        assertEquals(1, reporter.findings().size());
    }

    @Test
    void shadowReportsNothingForNormalArithmetic() throws Exception {
        TacFunction fn = buildFunction(
                "void good() {\n"
                        + "    int a = 5;\n"
                        + "    int b = a + 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n");
        R460ConstOverflowTransfer t = new R460ConstOverflowTransfer();
        t.setTypeRange(Integer.MIN_VALUE, Integer.MAX_VALUE, 4);
        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                t, ConstValue.UNKNOWN, ConstValue.CONFLICT);
        engine.analyzeIntra(fn);
        FindingReporter reporter = new FindingReporter();
        R460IntegerOverflowShadowChecker shadow =
                new R460IntegerOverflowShadowChecker(t, reporter);
        shadow.checkFunction(fn, null);
        assertEquals(0, shadow.getOverflowCount());
        assertEquals(0, shadow.getUnderflowCount());
        assertEquals(0, reporter.findings().size(),
                "no overflow → no findings");
    }

    @Test
    void shadowFindingHasCorrectRuleId() throws Exception {
        TacFunction fn = buildFunction(
                "void bad() {\n"
                        + "    int a = 2147483647;\n"
                        + "    int b = a + 1;\n"
                        + "    printIntLine(b);\n"
                        + "}\n");
        R460ConstOverflowTransfer t = new R460ConstOverflowTransfer();
        t.setTypeRange(Integer.MIN_VALUE, Integer.MAX_VALUE, 4);
        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                t, ConstValue.UNKNOWN, ConstValue.CONFLICT);
        engine.analyzeIntra(fn);
        FindingReporter reporter = new FindingReporter();
        R460IntegerOverflowShadowChecker shadow =
                new R460IntegerOverflowShadowChecker(t, reporter);
        shadow.checkFunction(fn, null);
        assertEquals(1, reporter.findings().size());
        Finding f = reporter.findings().get(0);
        assertTrue(f.ruleId().equals("IntegerOverflowOverflowShadow"),
                "rule id should be IntegerOverflowOverflowShadow");
    }
}
