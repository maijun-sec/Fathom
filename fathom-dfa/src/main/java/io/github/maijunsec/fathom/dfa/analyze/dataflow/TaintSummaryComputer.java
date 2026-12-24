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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460-4d (2026-08-11): taint-specific summary computer.
 *
 * <p>Extends {@link SummaryComputer} to populate the
 * {@code taintEffects} map with each var name's
 * post-analysis taint. The summary is computed by
 * running L1 intra analysis with the taint transfer
 * function, then collecting the final fact per var
 * name into the summary.</p>
 *
 * <h3>Cross-function flow</h3>
 *
 * <p>The summary enables the badSource pattern
 * (caller → helper → recv → caller):</p>
 *
 * <pre>
 *   void badSource(char *data) {
 *       int n = recv(socket, data, 100, 0);  // taints data
 *   }
 *   void bad() {
 *       char buf[100];
 *       badSource(buf);   // call site
 *       execlp(..., buf); // sink: taint should propagate
 *   }
 * </pre>
 *
 * <p>The summary of {@code badSource} records
 * {@code taintEffects["data"] = TAINTED}. When applied
 * at the {@code badSource(buf)} call site, the
 * applicator updates the caller's {@code buf} fact
 * to TAINTED, so the subsequent {@code execlp} sink
 * sees a tainted arg.</p>
 */
public class TaintSummaryComputer extends SummaryComputer {

    /**
     * Compute a taint-aware summary for the function.
     * Runs L1 with the taint transfer, then collects
     * each var's final taint into the summary.
     *
     * <p>Source calls (recv / fgets / ...) are detected
     * via {@link TaintSourceScanner} using the
     * {@code sourceFamily} set. Custom test source names
     * (e.g. {@code user_recv}) should be added to the
     * source family by the caller.</p>
     */
    public FunctionSummary<TaintValue, TaintValue, TaintValue>
            computeTaint(TacFunction fn,
                          TaintFlowTransfer transfer,
                          java.util.Set<String> sourceFamily) {
        FunctionSummary.Builder<TaintValue, TaintValue, TaintValue>
                b = FunctionSummary.builder();
        if (fn == null) return b.build();
        // 1. Run L1 with the taint transfer. Seed
        // taint source destinations via the scanner.
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                transfer, TaintValue.TOP, TaintValue.BOTTOM);
        Map<TacOperand.TacVar, TaintValue> sourceInit =
                TaintSourceScanner.scan(fn, sourceFamily);
        Map<TacOperand.TacVar, TaintValue> facts =
                engine.analyzeIntra(fn, sourceInit);
        // 2. Walk instructions for modifies/reads
        for (TacInstruction ins : walkInstructions(fn)) {
            TacOperand target = targetOf(ins);
            if (target instanceof TacOperand.TacVar tv) {
                b.modifies(tv.name());
            }
            for (TacOperand op : operandsOf(ins)) {
                if (op instanceof TacOperand.TacVar tv) {
                    b.reads(tv.name());
                }
            }
        }
        // 3. For each var name, record the post-call
        // taint in taintEffects. Aggregate by name
        // (SSA versions are local to fn). Tainted
        // wins; CLEAN/TOP are the default state and
        // don't need to be in the summary.
        for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                facts.entrySet()) {
            String name = e.getKey().name();
            TaintValue v = e.getValue();
            if (v == null) continue;
            if (v.isTainted()) {
                b.taintEffect(name, v);
            }
        }
        return b.build();
    }

    /** Convenience: use the default taint.sources
     *  family. */
    public FunctionSummary<TaintValue, TaintValue, TaintValue>
            computeTaint(TacFunction fn,
                          TaintFlowTransfer transfer) {
        return computeTaint(fn, transfer,
                TaintSourceScanner.defaultSources());
    }

    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Load ld) return ld.target();
        if (ins instanceof TacInstruction.Call cl) return cl.target();
        if (ins instanceof TacInstruction.Invoke iv) return iv.target();
        if (ins instanceof TacInstruction.Alloca alc) return alc.target();
        if (ins instanceof TacInstruction.Phi ph) return ph.target();
        if (ins instanceof TacInstruction.LoopPhi lp) return lp.target();
        if (ins instanceof TacInstruction.VAArg va) return va.target();
        return null;
    }

    private static List<TacOperand> operandsOf(TacInstruction ins) {
        List<TacOperand> out = new ArrayList<>();
        if (ins instanceof TacInstruction.Assign a) {
            out.add(a.source());
        } else if (ins instanceof TacInstruction.BinaryOp b) {
            out.add(b.left()); out.add(b.right());
        } else if (ins instanceof TacInstruction.UnaryOp u) {
            out.add(u.operand());
        } else if (ins instanceof TacInstruction.Cast c) {
            out.add(c.source());
        } else if (ins instanceof TacInstruction.Load ld) {
            out.add(ld.address());
        } else if (ins instanceof TacInstruction.Store st) {
            out.add(st.address()); out.add(st.value());
        } else if (ins instanceof TacInstruction.Call cl) {
            out.add(cl.function()); out.addAll(cl.arguments());
        } else if (ins instanceof TacInstruction.Invoke iv) {
            out.add(iv.function()); out.addAll(iv.arguments());
        }
        return out;
    }

    private static List<TacInstruction> walkInstructions(TacFunction fn) {
        List<TacInstruction> out = new ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) {
            out.addAll(b.instructions());
        }
        return out;
    }
}
