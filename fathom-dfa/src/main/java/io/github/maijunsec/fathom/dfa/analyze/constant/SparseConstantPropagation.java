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
package io.github.maijunsec.fathom.dfa.analyze.constant;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.SparseDataFlowAnalysis;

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

    /**
     * R269: the CFG liveness helper. It answers "which edges can control
     * flow still take?" &mdash; the same question the Z3 model of a merge
     * Phi and the checker's cross-block call walk ask, so all three use
     * one implementation.
     */
    private final CfgLiveness liveness;

    public SparseConstantPropagation(TacFunction function) {
        super(function, new ConstantLattice());
        this.liveness = CfgLiveness.of(function);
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
     *  invalidating any const-fact we previously held for it.
     *
     *  <p>R313: the rule used to kill <em>every</em> plain TacVar
     *  argument, because before R607 an address argument was lowered
     *  to a plain variable. R607 lowered the address to a typed
     *  {@code AddressOf} constant instead, so the rule now kills a
     *  variable only when the callee can actually write through the
     *  argument: a pointer, an array, a reference, an aggregate - or
     *  a scalar that is <em>not</em> passed by value.</p>
     *
     *  <p>A scalar passed by value is a copy: the callee cannot change
     *  the caller's variable, so the call does not invalidate the
     *  caller's constant. Killing it anyway threw away facts the
     *  analysis had earned - and it is the fact that says how big a
     *  copy is, which is how a buffer overflow hides behind a
     *  variable.</p> */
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
            if (!(arg instanceof TacOperand.TacVar tv)) {
                continue;
            }
            if (isScalarByValue(tv)) {
                // The callee gets a copy; the caller's variable is
                // untouched, so its constant survives the call.
                continue;
            }
            // Conservative: if the argument is a plain TacVar
            // (no GEP/Load wrapper), assume the call writes to
            // it. We don't track indirect addresses (GEP/Load)
            // here — the precision gain isn't worth the
            // complexity for Juliet goodG2B patterns.
            facts.put(tv, bottom);
        }
    }

    /** R313: whether the variable is a scalar the callee receives by
     *  value, which it therefore cannot modify. */
    private static boolean isScalarByValue(TacOperand.TacVar tv) {
        return tv.type() instanceof TacType.Primitive;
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
        // R269: fold a merge Phi by joining the values that actually
        // reach it.
        //
        // Before R269 the Phi arm returned the lattice's bottom, so
        // every merged variable was "not a constant" - the value
        // behind an if/else join was always lost, even when both
        // arms agreed. With the per-function Phi scope fixed (R269
        // TAC), the second and later functions of a file carry such
        // a Phi, so the loss turned into a wave of false positives:
        // the checker could no longer prove that the arithmetic on
        // the merged value was in range.
        if (ins instanceof TacInstruction.Phi ph) {
            return transferFromPhi(ph, facts);
        }
        return (ConstantLattice.Value) lattice.bottom();
    }

    /**
     * R269: fold a merge Phi by joining the values of the incoming
     * edges that can actually be taken.
     *
     * <p>An incoming edge whose source block is unreachable - because
     * a branch with a constant condition never goes there - carries
     * no value. Counting it would merge two different values and
     * lose the value the live arm leaves behind.</p>
     */
    @SuppressWarnings("unchecked")
    private ConstantLattice.Value transferFromPhi(
            TacInstruction.Phi ph,
            Map<TacOperand.TacVar, ConstantLattice.Value> facts) {
        ConstantLattice.Value result = null;
        boolean anyLive = false;
        for (TacInstruction.Phi.Incoming inc : liveness.liveIncoming(ph)) {
            anyLive = true;
            ConstantLattice.Value v;
            TacOperand src = inc.source();
            if (src instanceof TacOperand.TacConst c) {
                Object raw = c.value();
                if (raw instanceof Integer || raw instanceof Long
                        || raw instanceof Short || raw instanceof Byte
                        || raw instanceof Character) {
                    v = ConstantLattice.Value.ofConst(raw);
                } else {
                    v = (ConstantLattice.Value) lattice.top();
                }
            } else if (src instanceof TacOperand.TacVar tv) {
                ConstantLattice.Value f = facts.get(tv);
                v = f == null ? (ConstantLattice.Value) lattice.top() : f;
            } else {
                v = (ConstantLattice.Value) lattice.top();
            }
            result = result == null ? v : joinPhiValues(result, v);
        }
        if (!anyLive) {
            // Every incoming edge is unreachable: the merge itself
            // is unreachable, so nothing is known about its value.
            return (ConstantLattice.Value) lattice.top();
        }
        return result == null
                ? (ConstantLattice.Value) lattice.top() : result;
    }

    /**
     * R269: join two values that reach the same merge.
     *
     * <p>One arm being unknown makes the merged value unknown; two
     * different constants make it over-constrained; the same constant
     * on every arm keeps the value.</p>
     */
    private static ConstantLattice.Value joinPhiValues(
            ConstantLattice.Value a, ConstantLattice.Value b) {
        if (a.kind() == ConstantLattice.Kind.TOP
                || b.kind() == ConstantLattice.Kind.TOP) {
            return ConstantLattice.TOP;
        }
        if (a.kind() == ConstantLattice.Kind.BOTTOM
                || b.kind() == ConstantLattice.Kind.BOTTOM) {
            return ConstantLattice.BOTTOM;
        }
        if (a.constant().equals(b.constant())) return a;
        return ConstantLattice.BOTTOM;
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
