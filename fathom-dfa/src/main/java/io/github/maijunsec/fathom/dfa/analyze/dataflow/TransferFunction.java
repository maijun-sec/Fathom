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

import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460 (2026-08-11): per-instruction transfer function.
 *
 * <p>Each domain (taint / const / points-to) supplies a
 * {@code TransferFunction<V>} that says, for a given
 * instruction and an in-fact, what the out-fact is. The
 * transfer function is the *only* place where domain semantics
 * live — the {@link DataFlowEngine} is domain-agnostic.</p>
 *
 * <p>Three hook methods cover the full TAC instruction set:</p>
 * <ul>
 *   <li>{@link #transferInstruction} — for the bulk of
 *       instructions (Assign, BinaryOp, Cast, Load, Store, ...).
 *       Default: pass-through (in == out).</li>
 *   <li>{@link #transferCall} — for Call / Invoke, handles
 *       the call edge. Default: pass-through (callee param
 *       facts computed separately by the inter-procedural
 *       engine).</li>
 *   <li>{@link #transferReturn} — for Return, handles the
 *       return edge. Default: pass-through.</li>
 * </ul>
 *
 * <p>Call-edge propagation across functions is handled by
 * the engine's inter-procedural analysis (L2), not here.
 * This interface is the *intra-procedural* transfer — what
 * happens *inside* one function.</p>
 *
 * @param <V> the lattice value type
 */
public interface TransferFunction<V> {

    /** Default intra-procedural transfer: in-fact is unchanged
     *  unless the instruction explicitly modifies the value. */
    default V transferInstruction(TacInstruction ins, V in) {
        return in;
    }

    /** Transfer at a Call/Invoke boundary. The default is
     *  pass-through; the L1 engine never sees call boundaries
     *  as value changes (the L2 engine handles them). L3
     *  may override to record "this call invalidates state". */
    default V transferCall(TacInstruction.Call call, V in) {
        return in;
    }

    /** Transfer at a Return. The default is pass-through. */
    default V transferReturn(TacInstruction.Return ret, V in) {
        return in;
    }

    /** Hook for the L2 engine: given caller's arg-fact and
     *  callee param-fact (pre-call), compute the new callee
     *  param-fact. Default: use the caller's fact as the
     *  callee's param fact (i.e. caller drives callee).
     *  Taint transfer: caller.tainted_arg → callee.param.tainted.
     *  Const transfer: caller.const_arg → callee.param.const
     *  (subject to R109 taint-written filter). */
    default V propagateArgument(TacOperand arg, V argFact,
                                V calleeParamFact) {
        return join(argFact, calleeParamFact);
    }

    /** Hook for the L2 engine: given callee's return-fact and
     *  caller target-fact (pre-call), compute the new caller
     *  target-fact. Default: union. */
    default V propagateReturn(V returnFact, V callerTargetFact) {
        return join(returnFact, callerTargetFact);
    }

    /**
     * Hook for the L2 engine: the callee may have <em>written</em>
     * through the receiver, so the object the caller passed may have
     * changed - that is the write-back direction, the opposite of
     * {@link #propagateArgument}.
     *
     * <p>The engine calls this after the callee has been analysed and
     * joins the result into the caller's fact for the receiver
     * operand, so that what the callee wrote is visible to the
     * caller.</p>
     *
     * <p>Default: the callee's effect wins where the two disagree,
     * which is the safe direction for a taint domain (a write can
     * only add taint).</p>
     */
    default V propagateReceiverEffect(V calleeReceiverFact,
                                      V callerReceiverFact) {
        return join(calleeReceiverFact, callerReceiverFact);
    }

    /** Default join — used by propagateArgument /
     *  propagateReturn defaults. Concrete domains should
     *  override with proper lattice meet/join (e.g. taint
     *  "tainted wins over clean", const "specific wins,
     *  conflict → UNKNOWN"). */
    default V join(V a, V b) {
        // Default: prefer the more-specific value. If
        // either is null, return the other. Otherwise
        // return a (caller can override).
        if (a == null) return b;
        if (b == null) return a;
        return a;
    }

    /**
     * Convert a TAC literal ({@link
     * io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst}) into the
     * engine's value type. Used by
     * {@link DataFlowEngine#analyzeInter} when
     * propagating literal args (e.g. {@code inner(7)})
     * to the callee's param fact. Default: not supported
     * (returns null). Domain-specific transfer functions
     * override to support literal-folding (e.g. const
     * domains convert {@code 7} to {@code ConstValue.ofInt(7)}).
     */
    default V literalToValue(
            io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst tc) {
        return null;
    }
}
