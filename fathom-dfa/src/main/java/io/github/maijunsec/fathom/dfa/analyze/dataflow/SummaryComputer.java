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
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressCells;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460 v2 (2026-08-11): per-function summary computer.
 *
 * <p>Runs intra-procedural analysis on a single function
 * and produces a {@link FunctionSummary} capturing the
 * function's observable effects. The summary is
 * independent of caller context — it's a property of
 * the function alone. Callers use the summary at call
 * sites to update their own post-call state.</p>
 *
 * <p>What goes in the summary is domain-specific:
 * <ul>
 *   <li>modifies — names of vars written (always
 *       included; a {@link TransferFunction} detects
 *       writes via Assign targets, Store addresses,
 *       Call results stored to vars, etc.)</li>
 *   <li>reads — names of vars read (always included)</li>
 *   <li>taintEffects — domain-specific: which taint
 *       sources can reach which var names. Populated
 *       by taint transfer functions.</li>
 *   <li>constEffects — domain-specific: which param
 *       names have a const value at exit.</li>
 *   <li>pointsToEffects — domain-specific: which param
 *       names point to which abstract locations at exit.</li>
 *   <li>sinks — sink kinds reachable from any source
 *       within this function.</li>
 * </ul>
 *
 * <p>Default: computes modifies and reads by walking
 * the function's instructions. Domain-specific
 * subclasses override {@link #computeDomainEffects}
 * to add taint / const / points-to / sinks.</p>
 */
public class SummaryComputer {

    /**
     * Compute a summary for the given function using
     * the supplied transfer function. The transfer
     * function drives the intra analysis; the summary
     * computer extracts the observable effects.
     */
    public <V> FunctionSummary<V, V, V> compute(
            TacFunction fn,
            TransferFunction<V> transfer) {
        FunctionSummary.Builder<V, V, V> b = FunctionSummary.builder();
        if (fn == null) return b.build();
        // R617 (2026-11-17): the address-of cell model, so that a
        // store through a pointer can name the object it writes.
        AddressCells cells = AddressCells.of(fn);
        // Walk every instruction, extract the
        // function-level effects. The transfer function
        // drives the per-instruction semantics.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                extractEffects(ins, b, transfer, cells);
            }
        }
        computeDomainEffects(fn, b, transfer);
        return b.build();
    }

    /**
     * Extract function-level effects from one
     * instruction: which vars are written (modifies),
     * which are read (reads).
     */
    protected <V> void extractEffects(
            TacInstruction ins,
            FunctionSummary.Builder<V, V, V> b,
            TransferFunction<V> transfer) {
        extractEffects(ins, b, transfer, null);
    }

    /**
     * R617 (2026-11-17): effect extraction with the address-of cell
     * model.
     *
     * <p><b>What changed.</b> A {@code Store} has no target, so before
     * R617 the address it wrote through was only counted as a READ.
     * The summary of {@code void helper(int *x) { *x = 5; }} therefore
     * said "reads x" and nothing else — a caller could not tell that
     * the callee wrote through the pointer. Worse, before the R617-B1
     * TAC fix the store's address was an intermediate variable
     * ({@code deref_assign}) that named nothing the caller has, so
     * recovering "x" needed a points-to step that did not exist.</p>
     *
     * <p>Now the store contributes its address to {@code modifies}: the
     * pointer that was written through is exactly the thing a caller
     * has to invalidate. When the address designates a named object
     * (the {@code &x} case), that object's name is added too — that is
     * the caller-visible state that actually changed.</p>
     *
     * <p>The {@code cells} argument is {@code null} for the legacy
     * two-argument overload, which then behaves exactly as before.</p>
     */
    protected <V> void extractEffects(
            TacInstruction ins,
            FunctionSummary.Builder<V, V, V> b,
            TransferFunction<V> transfer,
            AddressCells cells) {
        // Producer (target) — modifies
        TacOperand target = targetOf(ins);
        if (target instanceof TacOperand.TacVar tv) {
            b.modifies(tv.name());
        }
        // R617: a store writes THROUGH its address. Name the pointer
        // that was written through (and the object it designates, when
        // that is known) so a caller can invalidate the right state.
        if (ins instanceof TacInstruction.Store st) {
            if (st.address() instanceof TacOperand.TacVar av) {
                b.modifies(av.name());
            }
            if (cells != null) {
                String object = cells.designatedObject(st.address());
                if (object != null) {
                    b.modifies(object);
                }
            }
        }
        // Operands — reads
        for (TacOperand op : operandsOf(ins)) {
            if (op instanceof TacOperand.TacVar tv) {
                b.reads(tv.name());
            }
        }
    }

    /**
     * Hook for domain-specific effect extraction.
     * Default: no domain effects. Subclasses override
     * to populate taint / const / points-to / sinks
     * based on the transfer function's results.
     */
    @SuppressWarnings("unchecked")
    protected <V> void computeDomainEffects(
            TacFunction fn,
            FunctionSummary.Builder<V, V, V> b,
            TransferFunction<V> transfer) {
        // Default: no domain effects. The base
        // FunctionSummary has empty taint/const/points-to
        // maps; subclass override to populate.
    }

    /**
     * Get the target (produced var) of an instruction.
     */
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

    /**
     * Get the operands of an instruction.
     */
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
        } else if (ins instanceof TacInstruction.GetElementPtr gep) {
            out.add(gep.base()); out.addAll(gep.indices());
        } else if (ins instanceof TacInstruction.ArrayLoad al) {
            out.add(al.base()); out.add(al.index());
        } else if (ins instanceof TacInstruction.ArrayStore as) {
            out.add(as.base()); out.add(as.index()); out.add(as.value());
        } else if (ins instanceof TacInstruction.Call cl) {
            out.add(cl.function()); out.addAll(cl.arguments());
        } else if (ins instanceof TacInstruction.Invoke iv) {
            out.add(iv.function()); out.addAll(iv.arguments());
        } else if (ins instanceof TacInstruction.Branch br) {
            out.add(br.condition());
        } else if (ins instanceof TacInstruction.Switch sw) {
            out.add(sw.condition());
        } else if (ins instanceof TacInstruction.Return r) {
            out.add(r.value());
        } else if (ins instanceof TacInstruction.Phi ph) {
            for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
                out.add(inc.source());
            }
        } else if (ins instanceof TacInstruction.LoopPhi lp) {
            for (TacInstruction.Phi.Incoming inc : lp.incoming()) {
                out.add(inc.source());
            }
        }
        return out;
    }
}
