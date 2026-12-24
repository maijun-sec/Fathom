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

import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * SSA-based sparse dataflow analysis.
 *
 * <p>Unlike classical iterative dataflow analysis (which propagates
 * bit vectors over the CFG), sparse analysis walks the def-use chain
 * of each variable exactly once. This gives worst-case O(E) complexity
 * where E is the number of def-use edges — for SSA-form programs
 * this is usually much smaller than the bit-vector approach.</p>
 *
 * <p>Subclasses define:
 * <ul>
 *   <li>{@link #initialFact(TacOperand.TacVar)} — the seed value before any
 *       instruction is seen.</li>
 *   <li>{@link #meet(Object, Object)} — combine two facts (defaults to the
 *       lattice's meet).</li>
 *   <li>{@link #transfer(TacInstruction, TacOperand.TacVar, Object)} — how one
 *       instruction transforms a per-variable fact.</li>
 * </ul>
 */
public abstract class SparseDataFlowAnalysis<V> {

    protected final TacFunction function;
    @SuppressWarnings("rawtypes")
    protected final Lattice lattice;   // raw type — lattice values are heterogeneous
    protected final DefUseChains chains;

    @SuppressWarnings("rawtypes")
    protected SparseDataFlowAnalysis(TacFunction function, Lattice lattice) {
        this.function = function;
        this.lattice  = lattice;
        this.chains   = DefUseChains.build(function);
    }

    @SuppressWarnings("unchecked")
    public final Map<TacOperand.TacVar, V> analyze() {
        java.util.Map<TacOperand.TacVar, V> out = new java.util.LinkedHashMap<>();
        java.util.Map<TacOperand.TacVar, V> initial = new java.util.LinkedHashMap<>();
        for (TacOperand.TacVar v : chains.allVariables()) {
            initial.put(v, initialFact(v));
        }
        java.util.Map<TacOperand.TacVar, V> facts = new java.util.LinkedHashMap<>(initial);
        java.util.Deque<TacOperand.TacVar> work = new java.util.ArrayDeque<>(chains.allVariables());

        while (!work.isEmpty()) {
            TacOperand.TacVar v = work.poll();
            V current = facts.get(v);
            for (TacInstruction use : chains.usesOf(v)) {
                V atUse = transfer(use, v, current);
                for (TacOperand.TacVar produced : producedAt(use)) {
                    V prev = facts.getOrDefault(produced, initial.get(produced));
                    V next = meet(prev, atUse);
                    if (!next.equals(prev)) {
                        facts.put(produced, next);
                        work.add(produced);
                    }
                }
            }
        }
        out.putAll(facts);
        return out;
    }

    @SuppressWarnings("unchecked")
    protected V initialFact(TacOperand.TacVar v) { return (V) lattice.top(); }

    @SuppressWarnings("unchecked")
    protected V meet(V a, V b) { return (V) lattice.meet(a, b); }

    /** Apply the per-use transfer: given the in-fact of variable v
     *  at instruction ins, what fact results for the produced
     *  variables? */
    protected V transfer(TacInstruction ins, TacOperand.TacVar v, V in) {
        return in;
    }

    /** The variables "produced" by ins (Phi target, Assign LHS, etc.). */
    protected java.util.Set<TacOperand.TacVar> producedAt(TacInstruction ins) {
        java.util.Set<TacOperand.TacVar> out = new java.util.HashSet<>();
        TacOperand target = null;
        if (ins instanceof TacInstruction.Assign a)                target = a.target();
        else if (ins instanceof TacInstruction.BinaryOp b)         target = b.target();
        else if (ins instanceof TacInstruction.UnaryOp u)          target = u.target();
        else if (ins instanceof TacInstruction.Cast c)            target = c.target();
        else if (ins instanceof TacInstruction.Load ld)           target = ld.target();
        else if (ins instanceof TacInstruction.Call cl)           target = cl.target();
        else if (ins instanceof TacInstruction.Invoke iv)         target = iv.target();
        else if (ins instanceof TacInstruction.VAArg va)          target = va.target();
        else if (ins instanceof TacInstruction.AtomicLoad aload)  target = aload.target();
        else if (ins instanceof TacInstruction.AtomicRMW armw)    target = armw.target();
        else if (ins instanceof TacInstruction.AtomicCmpXchg ace) target = ace.target();
        else if (ins instanceof TacInstruction.Alloca alc)        target = alc.target();
        else if (ins instanceof TacInstruction.Phi ph)            target = ph.target();
        else if (ins instanceof TacInstruction.LoopPhi lp)        target = lp.target();
        if (target instanceof TacOperand.TacVar tv) out.add(tv);
        return out;
    }

    /**
     * Lightweight def-use chains: for each variable, the list of
     * instructions that use it. Defs are inferred from producedAt
     * of each instruction.
     */
    public static final class DefUseChains {
        private final Map<TacOperand.TacVar, List<TacInstruction>> uses = new java.util.HashMap<>();
        private final List<TacOperand.TacVar> allVariables = new java.util.ArrayList<>();

        public static DefUseChains build(TacFunction fn) {
            DefUseChains c = new DefUseChains();
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    for (TacOperand.TacVar def : defsOf(ins)) {
                        if (!c.allVariables.contains(def)) c.allVariables.add(def);
                        c.uses.computeIfAbsent(def, k -> new java.util.ArrayList<>());
                    }
                    for (TacOperand op : operandsOf(ins)) {
                        if (op instanceof TacOperand.TacVar v && !c.allVariables.contains(v)) {
                            c.allVariables.add(v);
                        }
                    }
                }
            }
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    for (TacOperand op : operandsOf(ins)) {
                        if (op instanceof TacOperand.TacVar v) {
                            c.uses.computeIfAbsent(v, k -> new java.util.ArrayList<>()).add(ins);
                        }
                    }
                }
            }
            return c;
        }

        public List<TacInstruction> usesOf(TacOperand.TacVar v) {
            return uses.getOrDefault(v, java.util.List.of());
        }

        public List<TacOperand.TacVar> allVariables() { return java.util.List.copyOf(allVariables); }

        private static java.util.Set<TacOperand.TacVar> defsOf(TacInstruction ins) {
            java.util.Set<TacOperand.TacVar> out = new java.util.HashSet<>();
            TacOperand target = null;
            if (ins instanceof TacInstruction.Assign a)                target = a.target();
            else if (ins instanceof TacInstruction.BinaryOp b)         target = b.target();
            else if (ins instanceof TacInstruction.UnaryOp u)          target = u.target();
            else if (ins instanceof TacInstruction.Cast c)            target = c.target();
            else if (ins instanceof TacInstruction.Load ld)           target = ld.target();
            else if (ins instanceof TacInstruction.Call cl)           target = cl.target();
            else if (ins instanceof TacInstruction.Invoke iv)         target = iv.target();
            else if (ins instanceof TacInstruction.VAArg va)          target = va.target();
            else if (ins instanceof TacInstruction.AtomicLoad aload)  target = aload.target();
            else if (ins instanceof TacInstruction.AtomicRMW armw)    target = armw.target();
            else if (ins instanceof TacInstruction.AtomicCmpXchg ace) target = ace.target();
            else if (ins instanceof TacInstruction.Alloca alc)        target = alc.target();
            else if (ins instanceof TacInstruction.Phi ph)            target = ph.target();
        else if (ins instanceof TacInstruction.LoopPhi lp)        target = lp.target();
            if (target instanceof TacOperand.TacVar tv) out.add(tv);
            return out;
        }

        /** Enumerate every operand of an instruction (best effort). */
        public static java.util.List<TacOperand> operandsOf(TacInstruction ins) {
            java.util.List<TacOperand> out = new java.util.ArrayList<>();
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
            } else if (ins instanceof TacInstruction.ExtractValue ev) {
                out.add(ev.aggregate());
            } else if (ins instanceof TacInstruction.InsertValue iv) {
                out.add(iv.aggregate()); out.add(iv.value());
            } else if (ins instanceof TacInstruction.MemberLoad ml) {
                out.add(ml.base());
            } else if (ins instanceof TacInstruction.MemberStore ms) {
                out.add(ms.base()); out.add(ms.value());
            } else if (ins instanceof TacInstruction.ArrayLoad al) {
                out.add(al.base()); out.add(al.index());
            } else if (ins instanceof TacInstruction.ArrayStore as) {
                out.add(as.base()); out.add(as.index()); out.add(as.value());
            } else if (ins instanceof TacInstruction.Call cl) {
                out.add(cl.function()); out.addAll(cl.arguments());
            } else if (ins instanceof TacInstruction.Invoke iv) {
                out.add(iv.function()); out.addAll(iv.arguments());
            } else if (ins instanceof TacInstruction.VariadicCall vc) {
                out.add(vc.function()); out.addAll(vc.fixedArgs()); out.addAll(vc.varArgs());
            } else if (ins instanceof TacInstruction.AtomicLoad al) {
                out.add(al.address());
            } else if (ins instanceof TacInstruction.AtomicStore as) {
                out.add(as.address()); out.add(as.value());
            } else if (ins instanceof TacInstruction.AtomicRMW ar) {
                out.add(ar.address()); out.add(ar.value());
            } else if (ins instanceof TacInstruction.AtomicCmpXchg ace) {
                out.add(ace.address()); out.add(ace.expected()); out.add(ace.desired());
            } else if (ins instanceof TacInstruction.VAStart vs) {
                out.add(vs.vaList());
            } else if (ins instanceof TacInstruction.VAArg va) {
                out.add(va.vaList());
            } else if (ins instanceof TacInstruction.VAEnd ve) {
                out.add(ve.vaList());
            } else if (ins instanceof TacInstruction.Phi ph) {
                for (TacInstruction.Phi.Incoming inc : ph.incoming()) out.add(inc.source());
            } else if (ins instanceof TacInstruction.LoopPhi lp) {
                for (TacInstruction.Phi.Incoming inc : lp.incoming()) out.add(inc.source());
            } else if (ins instanceof TacInstruction.Branch br) {
                out.add(br.condition());
            } else if (ins instanceof TacInstruction.Switch sw) {
                out.add(sw.condition());
            } else if (ins instanceof TacInstruction.Return r) {
                out.add(r.value());
            }
            return out;
        }
    }
}
