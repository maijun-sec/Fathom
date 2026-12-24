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
package io.github.maijunsec.fathom.tac.translate;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * Tiny mem2reg-like promotion: replaces trivial
 * {@code Alloca → Load → Store} patterns with direct SSA propagation,
 * then drops the {@code Alloca}.
 *
 * <p>An {@code Alloca} is promotable when its only uses are
 * {@link TacInstruction.Load}, {@link TacInstruction.Store}, and
 * {@link TacInstruction.GetElementPtr} within the same function.</p>
 *
 * <p>This is intentionally minimal — a full mem2reg would need dominance
 * frontiers and SSA rewrite. v1 only handles the trivially-promotable
 * case (no address taken, no escape).</p>
 */
public final class Mem2Reg {

    private Mem2Reg() {}

    /** Run the pass on a function. Returns the number of allocas promoted. */
    public static int run(TacFunction fn) {
        if (fn == null) return 0;

        // 1) Find each Alloca target. Tally its uses.
        Map<TacOperand.TacVar, AllocaSite> sites = new HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloca a) {
                    sites.put(a.target(), new AllocaSite(a));
                }
            }
        }
        if (sites.isEmpty()) return 0;

        // 1b) Do NOT promote allocas of array types. The array
        // length information would be lost (the TacVar's type
        // would be demoted to the element type), breaking
        // out-of-bounds detection downstream. Arrays stay as
        // explicit Alloca/Load/Store so the size is preserved.
        for (TacOperand.TacVar key : List.copyOf(sites.keySet())) {
            AllocaSite s = sites.get(key);
            if (s.alloca.allocatedType() instanceof TacType.Array) {
                sites.remove(key);
            }
        }
        if (sites.isEmpty()) return 0;

        // 2) Walk every instruction. For each Load/Store/GEP on an alloca target, record.
        Set<TacOperand.TacVar> escapeViaParam = new HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                recordUse(sites, ins, escapeViaParam);
            }
        }

        // 3) Any alloca that escapes cannot be promoted.
        sites.keySet().removeAll(escapeViaParam);
        for (TacOperand.TacVar key : List.copyOf(sites.keySet())) {
            AllocaSite s = sites.get(key);
            if (s.escapes) sites.remove(key);
        }
        if (sites.isEmpty()) return 0;

        // 4) Replace Loads with the immediately-preceding Store's value.
        //    If no Store precedes a Load, drop the Load (reads zero).
        Map<TacBasicBlock, Map<Integer, TacOperand>> storeAt = new HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            Map<Integer, TacOperand> byIdx = new HashMap<>();
            TacOperand current = null;
            List<TacInstruction> insns = block.instructions();
            for (int i = 0; i < insns.size(); i++) {
                TacInstruction ins = insns.get(i);
                if (ins instanceof TacInstruction.Store st
                        && st.address() instanceof TacOperand.TacVar v
                        && sites.containsKey(v)) {
                    current = st.value();
                    byIdx.put(i, current);
                } else if (ins instanceof TacInstruction.Load ld
                        && ld.address() instanceof TacOperand.TacVar v
                        && sites.containsKey(v)) {
                    byIdx.put(i, current);
                }
            }
            if (!byIdx.isEmpty()) storeAt.put(block, byIdx);
        }

        // 5) Splice: replace each Load/Store/Alloca on a promotable target
        //    with the appropriate Assign / drop. Build a new list per
        //    block, then ask the block to atomically swap its instructions.
        int promoted = 0;
        for (TacBasicBlock block : fn.blocks()) {
            List<TacInstruction> original = block.instructions();
            List<TacInstruction> rewritten = new ArrayList<>(original.size());
            TacOperand current = null;
            for (int i = 0; i < original.size(); i++) {
                TacInstruction ins = original.get(i);
                if (ins instanceof TacInstruction.Alloca a && sites.containsKey(a.target())) {
                    promoted++;
                    continue; // drop the Alloca
                }
                if (ins instanceof TacInstruction.Store st
                        && st.address() instanceof TacOperand.TacVar v
                        && sites.containsKey(v)) {
                    current = st.value();
                    continue; // drop the Store; we'll emit Assign for reads
                }
                if (ins instanceof TacInstruction.Load ld
                        && ld.address() instanceof TacOperand.TacVar v
                        && sites.containsKey(v)) {
                    TacOperand val = current;
                    // R19: no prior Store in this block means the
                    // Alloca slot was never written. Emit the
                    // UNINIT sentinel so UninitializedReadChecker
                    // can flag the downstream use as CWE-457.
                    // (Previously this returned TacConst(0L) which
                    // silently hid the uninitialised read.)
                    if (val == null) val = new TacOperand.TacConst(TacOperand.TacConst.UNINIT, aType(v));
                    rewritten.add(new TacInstruction.Assign(ld.target(), val));
                    continue;
                }
                rewritten.add(ins);
            }
            block.replaceInstructions(rewritten);
        }
        return promoted;
    }

    private static io.github.maijunsec.fathom.tac.ir.TacType aType(TacOperand.TacVar v) {
        // The alloca carries a pointer; we need the allocatedType. Walk back.
        // Simpler: use TacType.UNKNOWN.
        return io.github.maijunsec.fathom.tac.ir.TacType.UNKNOWN;
    }

    private static void recordUse(Map<TacOperand.TacVar, AllocaSite> sites,
                                   TacInstruction ins,
                                   Set<TacOperand.TacVar> escape) {
        // Find the alloca target(s) referenced by this instruction.
        if (ins instanceof TacInstruction.Load ld) addRef(sites, ld.address(), escape);
        else if (ins instanceof TacInstruction.Store st) { addRef(sites, st.address(), escape); addRef(sites, st.value(), escape); }
        else if (ins instanceof TacInstruction.GetElementPtr gep) {
            addRef(sites, gep.base(), escape);
            for (TacOperand idx : gep.indices()) addRef(sites, idx, escape);
        }
        else if (ins instanceof TacInstruction.Call c) {
            addRef(sites, c.function(), escape);
            for (TacOperand a : c.arguments()) addRef(sites, a, escape);
            // R238: the receiver is the address of the object a member
            // call is made on.  It is a use of that address just like an
            // argument is, and the callee can write through it - so an
            // alloca that is only reachable this way must not be dropped
            // while the call still names it.
            addRef(sites, c.receiver(), escape);
        }
        else if (ins instanceof TacInstruction.Invoke iv) {
            addRef(sites, iv.function(), escape);
            for (TacOperand a : iv.arguments()) addRef(sites, a, escape);
        }
        else if (ins instanceof TacInstruction.Alloc al) { addRef(sites, al.target(), escape); }
        else if (ins instanceof TacInstruction.Free f) { addRef(sites, f.operand(), escape); }
        else if (ins instanceof TacInstruction.VAStart vs) { addRef(sites, vs.vaList(), escape); }
        else if (ins instanceof TacInstruction.VAArg va) { addRef(sites, va.vaList(), escape); }
        else if (ins instanceof TacInstruction.VAEnd ve) { addRef(sites, ve.vaList(), escape); }
        else if (ins instanceof TacInstruction.VariadicCall vc) {
            addRef(sites, vc.function(), escape);
            for (TacOperand a : vc.fixedArgs()) addRef(sites, a, escape);
            for (TacOperand a : vc.varArgs()) addRef(sites, a, escape);
        }
        else if (ins instanceof TacInstruction.AtomicLoad al) { addRef(sites, al.address(), escape); }
        else if (ins instanceof TacInstruction.AtomicStore as) { addRef(sites, as.address(), escape); addRef(sites, as.value(), escape); }
        else if (ins instanceof TacInstruction.AtomicRMW armw) {
            addRef(sites, armw.address(), escape); addRef(sites, armw.value(), escape);
        }
        else if (ins instanceof TacInstruction.AtomicCmpXchg ace) {
            addRef(sites, ace.address(), escape); addRef(sites, ace.expected(), escape); addRef(sites, ace.desired(), escape);
        }
        else if (ins instanceof TacInstruction.MemberLoad ml) { addRef(sites, ml.base(), escape); }
        else if (ins instanceof TacInstruction.MemberStore ms) { addRef(sites, ms.base(), escape); addRef(sites, ms.value(), escape); }
        else if (ins instanceof TacInstruction.ArrayLoad al) { addRef(sites, al.base(), escape); addRef(sites, al.index(), escape); }
        else if (ins instanceof TacInstruction.ArrayStore as) { addRef(sites, as.base(), escape); addRef(sites, as.index(), escape); addRef(sites, as.value(), escape); }
        else if (ins instanceof TacInstruction.BinaryOp bo) { addRef(sites, bo.left(), escape); addRef(sites, bo.right(), escape); }
        else if (ins instanceof TacInstruction.UnaryOp uo) { addRef(sites, uo.operand(), escape); }
        else if (ins instanceof TacInstruction.Cast ca) { addRef(sites, ca.source(), escape); }
        else if (ins instanceof TacInstruction.Assign a) { addRef(sites, a.source(), escape); }
        else if (ins instanceof TacInstruction.Phi ph) {
            for (TacInstruction.Phi.Incoming inc : ph.incoming()) addRef(sites, inc.source(), escape);
        }
        else if (ins instanceof TacInstruction.Return r) { addRef(sites, r.value(), escape); }
        else if (ins instanceof TacInstruction.ExtractValue ev) { addRef(sites, ev.aggregate(), escape); }
        else if (ins instanceof TacInstruction.InsertValue iv) {
            addRef(sites, iv.aggregate(), escape); addRef(sites, iv.value(), escape);
        }
        else if (ins instanceof TacInstruction.Alloca a) { /* the alloca itself */ }
        else if (ins instanceof TacInstruction.Branch b) { addRef(sites, b.condition(), escape); }
        else if (ins instanceof TacInstruction.Switch sw) { addRef(sites, sw.condition(), escape); }
    }

    private static void addRef(Map<TacOperand.TacVar, AllocaSite> sites,
                               TacOperand op, Set<TacOperand.TacVar> escape) {
        if (op instanceof TacOperand.TacVar v && sites.containsKey(v)) {
            // Found a use of an alloca slot outside of Load/Store/GEP.
            escape.add(v);
        }
    }

    private static final class AllocaSite {
        final TacInstruction.Alloca alloca;
        boolean escapes;
        AllocaSite(TacInstruction.Alloca alloca) { this.alloca = alloca; }
    }
}