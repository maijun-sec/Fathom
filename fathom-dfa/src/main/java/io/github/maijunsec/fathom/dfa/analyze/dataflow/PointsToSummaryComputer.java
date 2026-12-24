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
 * R460-21 (2026-08-12): extends
 * {@link SummaryComputer} to capture cross-function
 * points-to effects.
 *
 * <p>The base {@link SummaryComputer} walks a function
 * and records which var names are read / written.
 * This subclass additionally records:</p>
 *
 * <ul>
 *   <li><strong>return points-to</strong>: for each
 *       function, the points-to set of the value
 *       returned (the
 *       {@code Call} / {@code Return} chain's
 *       target). Callers can copy this points-to set
 *       to their own call-target var.</li>
 *   <li><strong>param points-to</strong>: for each
 *       param name, the points-to set at function
 *       exit. Callers can match this with the
 *       caller's argument var (already a points-to
 *       set) — they're aliases of the same
 *       underlying location, so the caller's
 *       argument var's points-to set should be
 *       joined with the callee's param points-to
 *       set (to refine the may-aliasing set).</li>
 *   <li><strong>alloc points-to</strong>: a map from
 *       param name to the points-to set of a fresh
 *       Alloca inside the callee that's returned
 *       or escapes to caller.</li>
 * </ul>
 *
 * <h3>Why this matters</h3>
 *
 * <p>CWE-122 (heap buffer overflow) is the primary
 * beneficiary. Patterns like:</p>
 * <pre>
 *   char *helper() {
 *       char *p = (char *)malloc(100);
 *       return p;
 *   }
 *   void bad() {
 *       char *buf = helper();
 *       buf[200] = 0;   // OOB on 100-byte alloc
 *   }
 * </pre>
 * The caller's {@code buf} must point to the
 * callee's fresh alloc. Without cross-fn
 * propagation, the caller's {@code buf} is
 * UNKNOWN and the OOB check has nothing to do.
 */
public final class PointsToSummaryComputer
        extends SummaryComputer {

    /**
     * Compute a points-to-aware summary for the
     * function. Uses {@link PointsToTransfer}
     * to compute per-var points-to sets, then
     * extracts the cross-fn effects.
     */
    public FunctionSummary<PointsToSet, PointsToSet, PointsToSet>
            computePointsToSummary(TacFunction fn) {
        // Build the basic summary (modifies / reads)
        @SuppressWarnings({"unchecked", "rawtypes"})
        FunctionSummary<PointsToSet, PointsToSet, PointsToSet>
                basic = (FunctionSummary) compute(
                fn, new PointsToTransfer());
        FunctionSummary.Builder<PointsToSet, PointsToSet, PointsToSet>
                b = FunctionSummary.builder();
        // Copy modifies + reads from the basic summary
        for (String v : basic.modifies) b.modifies(v);
        for (String v : basic.reads) b.reads(v);
        for (String v : basic.sinks) b.sink(v);
        if (fn == null) return b.build();
        // Now run intra with PointsToTransfer to get
        // the per-var points-to facts.
        PointsToTransfer xfer = new PointsToTransfer();
        DataFlowEngine<PointsToSet> engine = new DataFlowEngine<>(
                xfer, PointsToSet.UNKNOWN, PointsToSet.BOTTOM);
        Map<TacOperand.TacVar, PointsToSet> facts =
                engine.analyzeIntra(fn);
        if (facts == null) return b.build();
        // Step 1: extract "return points-to" — the
        // points-to set of the var that's returned.
        PointsToSet returnPts = extractReturnPointsTo(fn, facts);
        if (returnPts != null) {
            // Convention: store return points-to under
            // a synthetic var name "<fn>_return".
            b.pointsToEffect(fn.name() + "_return", returnPts);
        }
        // Step 2: for each param, the points-to set
        // at function exit. Param names are arg
        // names in the function (e.g. "p_0").
        for (String paramName : basic.reads) {
            PointsToSet p = lookupFactByName(facts, paramName);
            if (p != null && !p.isUniverse) {
                b.pointsToEffect(paramName, p);
            }
        }
        return b.build();
    }

    /**
     * Extract the points-to set of the value
     * returned by the function. Walks the
     * function's {@code Return} instructions and
     * looks up the value's points-to set.
     */
    private static PointsToSet extractReturnPointsTo(
            TacFunction fn,
            Map<TacOperand.TacVar, PointsToSet> facts) {
        PointsToSet join = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Return r) {
                    TacOperand v = r.value();
                    if (v instanceof TacOperand.TacVar tv) {
                        PointsToSet p = facts.get(tv);
                        if (p != null) {
                            join = (join == null) ? p : join.join(join, p);
                        }
                    }
                }
            }
        }
        return join;
    }

    /**
     * Look up a fact by var name (SSA-version
     * agnostic). Returns the most recent version
     * found.
     */
    private static PointsToSet lookupFactByName(
            Map<TacOperand.TacVar, PointsToSet> facts,
            String name) {
        PointsToSet best = null;
        int bestVer = Integer.MIN_VALUE;
        for (Map.Entry<TacOperand.TacVar, PointsToSet> e :
                facts.entrySet()) {
            TacOperand.TacVar v = e.getKey();
            if (v.name().equals(name) && v.version() >= bestVer) {
                best = e.getValue();
                bestVer = v.version();
            }
        }
        return best;
    }
}
