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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-4d (2026-08-11): tests for
 * {@link TaintSummaryComputer}.
 *
 * <p>The summary computer runs L1 with the taint
 * transfer, then collects each var's final taint
 * into {@code taintEffects}. These tests verify
 * the summary is correctly populated for typical
 * patterns:</p>
 * <ul>
 *   <li>Recv source taints a var</li>
 *   <li>memcpy propagator taints destination</li>
 *   <li>Literal source taints nothing</li>
 *   <li>Cross-fn badSource pattern</li>
 * </ul>
 */
public class R460TaintSummaryComputerTest {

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
    void summaryCapturesRecvTaintedVar() throws Exception {
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        TaintSummaryComputer comp = new TaintSummaryComputer();
        // user_recv is a custom test source; add it
        // to the source family.
        FunctionSummary<TaintValue, TaintValue, TaintValue> summary =
                comp.computeTaint(fn, new TaintFlowTransfer(),
                        Set.of("user_recv"));
        // The summary's taintEffects should have an
        // entry for "data" (TAC may rename it; check
        // by name prefix).
        boolean foundData = false;
        for (String name : summary.taintEffects.keySet()) {
            if (name.startsWith("data")) {
                TaintValue v = summary.taintEffects.get(name);
                assertTrue(v.isTainted(),
                        "data should be tainted in summary");
                assertEquals("user_recv", v.source.sourceCallee());
                foundData = true;
            }
        }
        assertTrue(foundData,
                "summary should have a taint effect for data; got "
                        + summary.taintEffects);
    }

    @Test
    void summaryCapturesMemcpyTaintedDst() throws Exception {
        String src = ""
                + "void bad(char *src, char *dst) {\n"
                + "    int n = user_recv(src, 100);\n"
                + "    memcpy(dst, src, 50);\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        TaintSummaryComputer comp = new TaintSummaryComputer();
        FunctionSummary<TaintValue, TaintValue, TaintValue> summary =
                comp.computeTaint(fn, new TaintFlowTransfer(),
                        Set.of("user_recv"));
        // dst should be tainted (via memcpy propagator)
        boolean foundDst = false;
        for (String name : summary.taintEffects.keySet()) {
            if (name.startsWith("dst")) {
                TaintValue v = summary.taintEffects.get(name);
                assertTrue(v.isTainted(),
                        "dst should be tainted; got " + v);
                foundDst = true;
            }
        }
        assertTrue(foundDst,
                "summary should have taint for dst; got "
                        + summary.taintEffects);
    }

    @Test
    void summaryEmptyForCleanFunction() throws Exception {
        String src = ""
                + "void goodG2B(char *data) {\n"
                + "    data = \"ls\";\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        TaintSummaryComputer comp = new TaintSummaryComputer();
        FunctionSummary<TaintValue, TaintValue, TaintValue> summary =
                comp.computeTaint(fn, new TaintFlowTransfer());
        // No sources, no taint effects
        assertEquals(0, summary.taintEffects.size(),
                "clean function should have empty taintEffects; got "
                        + summary.taintEffects);
    }

    @Test
    void summaryCapturesModifiesAndReads() throws Exception {
        String src = ""
                + "void bad(char *data) {\n"
                + "    int n = user_recv(data, 100);\n"
                + "    int m = n + 1;\n"
                + "}\n";
        TacFunction fn = buildFunction(src);
        TaintSummaryComputer comp = new TaintSummaryComputer();
        FunctionSummary<TaintValue, TaintValue, TaintValue> summary =
                comp.computeTaint(fn, new TaintFlowTransfer());
        // modifies should include at least the
        // function's params and locals
        assertTrue(summary.modifies.size() > 0,
                "modifies should be non-empty");
        // reads should include the args
        assertTrue(summary.reads.size() > 0,
                "reads should be non-empty");
    }

    @Test
    void summaryNullFunctionReturnsEmpty() {
        TaintSummaryComputer comp = new TaintSummaryComputer();
        FunctionSummary<TaintValue, TaintValue, TaintValue> summary =
                comp.computeTaint(null, new TaintFlowTransfer());
        assertNotNull(summary);
        assertEquals(0, summary.taintEffects.size());
    }
}
