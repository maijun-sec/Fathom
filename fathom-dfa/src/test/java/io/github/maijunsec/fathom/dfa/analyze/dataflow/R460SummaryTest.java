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

import java.util.List;
import java.util.Map;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460 v2 (2026-08-11): test the summary-based
 * cross-function data flow analysis.
 *
 * <p>Scenario: {@code helper(int *x)} writes to
 * {@code *x}. {@code caller()} calls {@code helper(&data)}
 * then uses {@code data}. The summary for {@code helper}
 * should record "writes to x". The applicator should
 * update the caller's post-call state for {@code data}
 * to UNKNOWN (or whatever the summary's effect says).</p>
 *
 * <p>This is the natural fix for the R459 "after-call
 * kill" problem. v1 (R91-2 fixpoint) tried to express
 * this with a {@code killAddressTakenArgs} hack. v2
 * (summary-based) expresses it cleanly: the callee's
 * summary captures the write, the caller's post-call
 * state reflects it.</p>
 */
public class R460SummaryTest {

    @Test
    void summaryCapturesCalleeWrite() throws Exception {
        // helper: writes to *x.  The TAC builder lowers the write
        // through the pointer itself (R617):
        //   *(x_0) = 5
        // so the summary's modifies set names the pointer that was
        // written through — "x" — and not an intermediate deref
        // variable.  Before R617 the shape was
        //   deref_0 = *(x_0); *(deref_assign_0) = 5
        // and the summary could only see the intermediate name, so
        // recovering "x" needed a points-to step that did not exist.
        String src = ""
                + "void helper(int *x) {\n"
                + "    *x = 5;\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();

        TacFunction helper = null;
        for (TacFunction f : prog.functions()) {
            if ("helper".equals(f.name())) { helper = f; break; }
        }
        assertNotNull(helper, "helper not found");

        SummaryComputer computer = new SummaryComputer();
        FunctionSummary<Object, Object, Object> summary =
                computer.compute(helper, new NoopTransfer());
        // The summary captures the write through the pointer, so the
        // pointer's own name is what a caller has to match against.
        assertTrue(summary.reads.contains("x"),
                "summary.reads should contain 'x' (param read); got "
                        + summary.reads);
        assertTrue(summary.modifies.contains("x"),
                "summary.modifies should contain 'x' (the pointer written "
                        + "through); got " + summary.modifies);
    }

    @Test
    void summaryCapturesDirectWrite() throws Exception {
        // helper: writes to x (no pointer indirection).
        // The summary's modifies set should contain
        // "x" directly.
        String src = ""
                + "void helper(int x) {\n"
                + "    x = 5;\n"
                + "}\n"
                + "void caller() {\n"
                + "    int data = 0;\n"
                + "    helper(data);\n"
                + "    int result = data + 1;\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();

        TacFunction helper = null;
        for (TacFunction f : prog.functions()) {
            if ("helper".equals(f.name())) { helper = f; break; }
        }
        assertNotNull(helper, "helper not found");
        SummaryComputer computer = new SummaryComputer();
        FunctionSummary<Object, Object, Object> summary =
                computer.compute(helper, new NoopTransfer());
        // The summary captures that helper writes to
        // x (the param). Callers can use this at the
        // call site: if they pass `data` and helper
        // is by-value, data is unchanged; if by-ref,
        // data is overwritten. The name-based
        // applicator would match the param name.
        assertTrue(summary.modifies.contains("x"),
                "summary.modifies should contain 'x' for direct write; got "
                        + summary.modifies);
    }

    @Test
    void applicatorUpdatesCallerAfterCall() throws Exception {
        // Summary-based pre-call vs post-call: the
        // summary says "x" is modified; the
        // caller's "data" var (when passed by
        // reference) is aliased. The applicator
        // (without points-to) updates by name
        // match. For by-value args, no update
        // (caller's data is unchanged).
        String src = ""
                + "void helper(int x) {\n"
                + "    x = 5;\n"
                + "}\n"
                + "void caller() {\n"
                + "    int data = 0;\n"
                + "    helper(data);\n"
                + "    int result = data + 1;\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();

        TacFunction helper = null;
        for (TacFunction f : prog.functions()) {
            if ("helper".equals(f.name())) { helper = f; break; }
        }
        assertNotNull(helper, "helper not found");
        SummaryComputer computer = new SummaryComputer();
        FunctionSummary<Object, Object, Object> summary =
                computer.compute(helper, new NoopTransfer());

        Map<TacOperand.TacVar, Object> callerFacts = new java.util.LinkedHashMap<>();
        for (TacOperand.TacVar v : collectVars(prog)) {
            callerFacts.put(v, "CLEAN");
        }

        Map<TacOperand.TacVar, Object> postCallFacts =
                SummaryApplicator.callerStateAfterCall(
                        callerFacts, null, summary,
                        new NoopTransfer(), "TOP");
        // By-value: caller's data is NOT modified
        // by helper. So data_0's fact should still
        // be CLEAN.
        for (Map.Entry<TacOperand.TacVar, Object> e :
                postCallFacts.entrySet()) {
            if ("data".equals(e.getKey().name())) {
                assertTrue("CLEAN".equals(e.getValue()),
                        "data's post-call fact should be CLEAN "
                                + "(by-value, helper doesn't modify caller's data); got "
                                + e.getValue());
            }
        }
    }

    /**
     * Collect every TacVar referenced in the program.
     */
    private static java.util.Set<TacOperand.TacVar> collectVars(
            TacProgram prog) {
        java.util.Set<TacOperand.TacVar> out =
                new java.util.LinkedHashSet<>();
        for (TacFunction fn : prog.functions()) {
            for (TacOperand.TacVar p : fn.parameters()) out.add(p);
            for (var block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    collectVars(ins, out);
                }
            }
        }
        return out;
    }

    private static void collectVars(TacInstruction ins,
                                    java.util.Set<TacOperand.TacVar> out) {
        TacOperand target = targetOf(ins);
        if (target instanceof TacOperand.TacVar tv) out.add(tv);
        for (TacOperand op : operandsOf(ins)) {
            if (op instanceof TacOperand.TacVar tv) out.add(tv);
        }
    }

    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.Call cl) return cl.target();
        return null;
    }

    private static List<TacOperand> operandsOf(TacInstruction ins) {
        List<TacOperand> out = new java.util.ArrayList<>();
        if (ins instanceof TacInstruction.Assign a) out.add(a.source());
        else if (ins instanceof TacInstruction.BinaryOp b) {
            out.add(b.left()); out.add(b.right());
        } else if (ins instanceof TacInstruction.Call cl) {
            out.add(cl.function()); out.addAll(cl.arguments());
        }
        return out;
    }

    /** No-op transfer function for tests that don't
     *  care about domain semantics. */
    private static class NoopTransfer implements TransferFunction<Object> {
        @Override
        public Object transferInstruction(TacInstruction ins, Object in) {
            return in;
        }
    }
}
