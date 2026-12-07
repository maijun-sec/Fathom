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
package org.fathom.dfa.analyze;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

/**
 * Sparse constant propagation on SSA form.
 *
 * <p>For each variable, the analysis computes the most specific lattice
 * value the program can prove: top (unknown), constant, bottom
 * (over-constrained).</p>
 *
 * <h2>Algorithm (R33 rewrite)</h2>
 *
 * <p>The base {@link SparseDataFlowAnalysis#analyze()} framework calls
 * {@code transfer(ins, v, inFact)} per use of each variable, but that
 * signature only provides the per-use fact for one variable, not the
 * per-def fact of every operand in the instruction. Constant folding
 * needs per-operand facts, so we override {@link #analyze()} directly:</p>
 *
 * <ol>
 *   <li>Walk every instruction in the function.</li>
 *   <li>Classify each instruction: Assign-from-Const, Assign-from-Var,
 *       BinaryOp-of-Const, etc. Use the current per-def fact map to look
 *       up operand facts.</li>
 *   <li>Update the per-def fact map. Repeat to fixed point (capped at
 *       64 iterations, defending against def-use cycles).</li>
 * </ol>
 *
 * <p>R33's contribution over the R26 stub:</p>
 * <ul>
 *   <li>Assign-from-Const → CONST (the only case R26 handled)</li>
 *   <li>Assign-from-TacVar → propagate the source's current fact
 *       (chain resolution: a=2; b=a; c=b; ⇒ c=2)</li>
 *   <li>BinaryOp with both sides known integer constants → fold
 *       (PLUS, MINUS, MULT, BITAND, BITOR, BITXOR, SHL,
 *       SHR, DIV with non-zero rhs, MOD with non-zero rhs)</li>
 *   <li>Cast of a known constant → keep the constant</li>
 *   <li>Everything else (Call, Load, GEP, Invoke, Phi) → BOTTOM</li>
 * </ul>
 *
 * <p>These facts are what {@link IntegerOverflowChecker} uses to suppress
 * false positives on Juliet CWE-190/191 goodG2B patterns:
 * {@code data = 2; result = data + 1;} produces a const-folded
 * {@code 2 + 1 = 3}, and the engine knows it can't overflow.</p>
 */
public final class SparseConstantPropagation extends SparseDataFlowAnalysis<ConstantLattice.Value> {

    public SparseConstantPropagation(TacFunction function) {
        super(function, new ConstantLattice());
    }

    @Override
    protected ConstantLattice.Value initialFact(TacOperand.TacVar v) {
        return ConstantLattice.TOP;
    }

    /** R33 entry. The base class's {@code analyze()} is final, so we
     *  use a different name and call it from {@link #result()}.
     *  Iterates the function to fixed point on the per-def fact map. */
    public Map<TacOperand.TacVar, ConstantLattice.Value> propagate() {
        // Build the initial fact map: every variable starts at TOP.
        // We need to know all variables up front.
        java.util.Set<TacOperand.TacVar> allVars = collectAllVars();
        Map<TacOperand.TacVar, ConstantLattice.Value> facts =
                new LinkedHashMap<>();
        for (TacOperand.TacVar v : allVars) {
            facts.put(v, initialFact(v));
        }
        // Walk every instruction, computing each target's fact.
        // A target's fact is determined by its instruction (Assign,
        // BinaryOp, Cast, ...). To let propagation reach a fixed
        // point, we repeatedly walk the function until no
        // target's fact changes.
        List<TacInstruction> instructions = allInstructions();
        for (int iter = 0; iter < 64; iter++) {
            boolean changed = false;
            for (TacInstruction ins : instructions) {
                // R33.1: passing address-taken args to a Call/Invoke
                // invalidates the fact of the operand var. Otherwise
                // the bad() Juliet pattern
                //   data = ' ';
                //   fscanf(&data);
                //   result = data + 1;
                // would be reported as `data = ' '` (initial assign)
                // and `result = ' ' + 1 = 33`, which is in range, so
                // the propagator wrongly marks result as a non-
                // overflowing constant. In reality, `data` after
                // fscanf is unbounded.
                killAddressTakenArgs(ins, facts);
                Set<TacOperand.TacVar> targets = producedAt(ins);
                if (targets.isEmpty()) continue;
                for (TacOperand.TacVar target : targets) {
                    ConstantLattice.Value newFact = transfer(ins, target, facts);
                    ConstantLattice.Value prev = facts.get(target);
                    if (prev == null || !prev.equals(newFact)) {
                        facts.put(target, newFact);
                        changed = true;
                    }
                }
            }
            if (!changed) break;
        }
        return facts;
    }

    /** For each Call/Invoke, mark every TacVar that appears as a
     *  direct address-taken argument (i.e. its name matches a local
     *  var, no dereference) as BOTTOM. This is a conservative
     *  approximation: a call may write to the passed address,
     *  invalidating any const-fact we previously held for it. */
    @SuppressWarnings("unchecked")
    private void killAddressTakenArgs(TacInstruction ins,
                                      Map<TacOperand.TacVar,
                                          ConstantLattice.Value> facts) {
        java.util.List<TacOperand> args = java.util.List.of();
        if (ins instanceof TacInstruction.Call c) {
            args = c.arguments();
        } else if (ins instanceof TacInstruction.Invoke iv) {
            args = iv.arguments();
        }
        ConstantLattice.Value bottom = (ConstantLattice.Value) lattice.bottom();
        for (TacOperand arg : args) {
            if (arg instanceof TacOperand.TacVar tv) {
                // Conservative: if the argument is a plain TacVar
                // (no GEP/Load wrapper), assume the call writes to
                // it. We don't track indirect addresses (GEP/Load)
                // here — the precision gain isn't worth the
                // complexity for Juliet goodG2B patterns.
                facts.put(tv, bottom);
            }
        }
    }

    /** Compute {@code ins}'s per-target fact, using {@code facts} as
     *  a snapshot of each variable's current per-def fact in the
     *  function. */
    @SuppressWarnings("unchecked")
    private ConstantLattice.Value transfer(TacInstruction ins,
                                           TacOperand.TacVar target,
                                           Map<TacOperand.TacVar,
                                               ConstantLattice.Value> facts) {
        if (ins instanceof TacInstruction.Assign a) {
            return transferFromAssign(a.source(), facts);
        }
        if (ins instanceof TacInstruction.BinaryOp b) {
            return transferFromBinaryOp(b, facts);
        }
        if (ins instanceof TacInstruction.Cast c) {
            return transferFromAssign(c.source(), facts);
        }
        // R37.x: Phi handling falls back when Phi insertion is
        // disabled in the IR layer (it introduces SSA leaks at
        // if/else merge blocks). When R38+ re-enables Phi nodes,
        // the meet logic stays in transferFromPhi below
        // (commented) and can be restored as-is.
        //
        // if (ins instanceof TacInstruction.Phi ph) {
        //     return transferFromPhi(ph, facts);
        // }
        return (ConstantLattice.Value) lattice.bottom();
    }

    /**
     * R37 (disabled): fold Phi nodes by taking the meet of each
     * incoming source's per-def fact. Kept for reference when R38+
     * re-enables Phi insertion with proper per-block SSA.
     */
    @SuppressWarnings("unchecked")
    private ConstantLattice.Value transferFromPhi(
            TacInstruction.Phi ph,
            Map<TacOperand.TacVar, ConstantLattice.Value> facts) {
        ConstantLattice.Value result = null;
        for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
            TacOperand src = inc.source();
            if (!(src instanceof TacOperand.TacVar tv)) {
                return (ConstantLattice.Value) lattice.bottom();
            }
            ConstantLattice.Value v = facts.get(tv);
            if (v == null) v = (ConstantLattice.Value) lattice.top();
            if (result == null) {
                result = v;
            } else {
                result = (ConstantLattice.Value) lattice.meet(result, v);
            }
        }
        if (result == null) return (ConstantLattice.Value) lattice.top();
        return result;
    }

    private ConstantLattice.Value transferFromAssign(TacOperand src,
            Map<TacOperand.TacVar, ConstantLattice.Value> facts) {
        if (src instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v == null) return (ConstantLattice.Value) lattice.bottom();
            if (v instanceof Integer || v instanceof Long
                    || v instanceof Short || v instanceof Byte
                    || v instanceof Character) {
                return ConstantLattice.Value.ofConst(v);
            }
            // R36: Float and Double literals propagate as CONST
            // (but BinaryOp float arithmetic does not fold — see
            // {@link transferFromBinaryOp}). Juliet CWE-369
            // goodG2B families look like
            //   data = 0.0F;
            //   data = 2.0F;     // const 2.0F
            //   int r = (int)(100.0 / data);
            // — the divisor `data` is a const non-zero float, and
            // the checker can short-circuit and skip Z3.
            if (v instanceof Float || v instanceof Double) {
                return ConstantLattice.Value.ofConst(v);
            }
            return (ConstantLattice.Value) lattice.bottom();
        }
        if (src instanceof TacOperand.TacVar v) {
            // Use the source's current def-fact. If the source is
            // TOP, propagate TOP (so later uses of the dest get
            // re-checked when the source becomes known).
            ConstantLattice.Value srcFact = facts.get(v);
            if (srcFact == null) return (ConstantLattice.Value) lattice.top();
            return srcFact;
        }
        return (ConstantLattice.Value) lattice.bottom();
    }

    private ConstantLattice.Value transferFromBinaryOp(TacInstruction.BinaryOp b,
            Map<TacOperand.TacVar, ConstantLattice.Value> facts) {
        // Resolve both operands via the current fact map. Only fold
        // when both sides are known integer constants; if either is
        // TOP, the result is TOP (later iterations re-evaluate).
        Object lv = resolveIntegral(b.left(), facts);
        Object rv = resolveIntegral(b.right(), facts);
        if (lv == null || rv == null) {
            return (ConstantLattice.Value) lattice.top();
        }
        // R60: handle Character constants — Juliet tests
        // (e.g. CWE191 fscanf_multiply's `data = ' '`) use
        // character literals as sources, and the un-folded
        // BinaryOp then has Character on one side. A direct
        // `(Number) lv` cast would throw ClassCastException.
        long l;
        if (lv instanceof Number nl) l = nl.longValue();
        else if (lv instanceof Character ch) l = ch.charValue();
        else return (ConstantLattice.Value) lattice.top();
        long r;
        if (rv instanceof Number nr) r = nr.longValue();
        else if (rv instanceof Character chr) r = chr.charValue();
        else return (ConstantLattice.Value) lattice.top();
        try {
            switch (b.op()) {
                case PLUS: return ConstantLattice.Value.ofConst(l + r);
                case MINUS: return ConstantLattice.Value.ofConst(l - r);
                case MULT: return ConstantLattice.Value.ofConst(l * r);
                case BITAND: return ConstantLattice.Value.ofConst(l & r);
                case BITOR:  return ConstantLattice.Value.ofConst(l | r);
                case BITXOR: return ConstantLattice.Value.ofConst(l ^ r);
                case SHL: return ConstantLattice.Value.ofConst(l << r);
                case SHR: return ConstantLattice.Value.ofConst(l >> r);
                case DIV:
                    if (r == 0) return (ConstantLattice.Value) lattice.bottom();
                    return ConstantLattice.Value.ofConst(l / r);
                case MOD:
                    if (r == 0) return (ConstantLattice.Value) lattice.bottom();
                    return ConstantLattice.Value.ofConst(l % r);
                default: return (ConstantLattice.Value) lattice.bottom();
            }
        } catch (ArithmeticException ex) {
            return (ConstantLattice.Value) lattice.bottom();
        }
    }

    /** Returns the integer value of {@code op} when it is provably
     *  a known integer constant (direct literal or per-def fact);
     *  otherwise null. */
    private Object resolveIntegral(TacOperand op,
            Map<TacOperand.TacVar, ConstantLattice.Value> facts) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer || v instanceof Long
                    || v instanceof Short || v instanceof Byte
                    || v instanceof Character) {
                return v;
            }
            return null;
        }
        if (op instanceof TacOperand.TacVar v) {
            ConstantLattice.Value f = facts.get(v);
            if (f == null || !f.isConst()) return null;
            Object cv = f.constant();
            if (cv instanceof Integer || cv instanceof Long
                    || cv instanceof Short || cv instanceof Byte
                    || cv instanceof Character) {
                return cv;
            }
        }
        return null;
    }

    /** Collects every TacVar that appears as a target or operand in
     *  any instruction in {@code function}. */
    private java.util.Set<TacOperand.TacVar> collectAllVars() {
        java.util.Set<TacOperand.TacVar> out = new java.util.HashSet<>();
        for (TacBasicBlock block : function.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                for (TacOperand.TacVar tgt : producedAt(ins)) {
                    out.add(tgt);
                }
                for (TacOperand op : DefUseChains.operandsOf(ins)) {
                    if (op instanceof TacOperand.TacVar tv) out.add(tv);
                }
            }
        }
        return out;
    }

    private List<TacInstruction> allInstructions() {
        List<TacInstruction> out = new java.util.ArrayList<>();
        for (TacBasicBlock block : function.blocks()) {
            out.addAll(block.instructions());
        }
        return out;
    }
}
