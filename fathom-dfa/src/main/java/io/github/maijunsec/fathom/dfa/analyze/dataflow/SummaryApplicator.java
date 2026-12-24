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
 * R460 v2 (2026-08-11): apply a callee's summary at a
 * call site to update the caller's post-call state.
 *
 * <p>The summary is the cross-function communication
 * medium. The applicator translates summary effects
 * (modifies / taint / const / points-to) into caller
 * state changes:</p>
 *
 * <ul>
 *   <li>For each var name in {@code summary.modifies}:
 *       the caller's fact for that var (in any
 *       subsequent use) becomes the summary's effect
 *       (e.g. UNKNOWN / TAINTED / the new const).</li>
 *   <li>For each var name in {@code summary.reads}:
 *       no caller-state change (the callee just looked
 *       at the caller's value).</li>
 * </ul>
 *
 * <p>Why this is better than R91-2 fixpoint: the
 * pre-call / post-call distinction is explicit. The
 * caller's pre-call state is whatever it was at the
 * call instruction. The post-call state is computed
 * by applying the summary. There is no "summary of
 * the summary" — each function's summary is computed
 * once (Phase 1) and applied at every call site
 * (Phase 2).</p>
 *
 * <p>Two-step application:
 * <ol>
 *   <li>{@link #callerStateBeforeCall} — the caller's
 *       state at the call site (read-only, by the
 *       checker that needs the fact).
 *   <li>{@link #callerStateAfterCall} — the caller's
 *       state after the call returns, with the
 *       summary's effects applied.
 * </ol>
 *
 * <p>Concrete checkers can ask for the pre-call or
 * post-call fact at any var name. The
 * {@code post-call} mode is the right answer for
 * the "use after call" pattern (e.g. the BAD case
 * {@code fscanf(&data); result = data + 1;}). The
 * pre-call mode is the right answer for "use
 * between def and call" (e.g. R441 BFS).</p>
 */
public final class SummaryApplicator {

    private SummaryApplicator() {}

    /**
     * Apply a callee's summary to the caller's
     * post-call state. Returns a new fact map for the
     * caller (does not mutate input).
     *
     * @param callerFacts the caller's pre-call facts
     * @param call the call instruction
     * @param summary the callee's summary
     * @param transfer the domain transfer function
     * @param top the lattice's top value
     * @return a new map representing the caller's
     *         post-call state
     */
    public static <V> java.util.Map<io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar, V>
            callerStateAfterCall(
                    java.util.Map<io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar, V>
                            callerFacts,
                    TacInstruction.Call call,
                    FunctionSummary<V, V, V> summary,
                    TransferFunction<V> transfer,
                    V top) {
        java.util.Map<io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar, V>
                result = new java.util.LinkedHashMap<>(callerFacts);
        if (summary == null) return result;
        // For each var name in summary.modifies, the
        // caller's fact for any var with that name is
        // updated to the summary's effect.
        for (java.util.Map.Entry<io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar, V>
                e : callerFacts.entrySet()) {
            io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar v = e.getKey();
            if (summary.modifies.contains(v.name())) {
                // Apply the summary's effect for this
                // var name. Default: top (UNSAFE — the
                // callee might have written anything).
                // Subclass / transfer-function override
                // can supply a more specific effect.
                V effect = lookupEffect(
                        summary, v.name(), top);
                if (effect != null) {
                    result.put(v, transfer.join(e.getValue(), effect));
                } else {
                    result.put(v, top);
                }
            }
        }
        return result;
    }

    /**
     * Look up the summary's effect for a var name.
     * Tries taint / const / points-to in order;
     * returns the first non-null, or top if all are null.
     */
    @SuppressWarnings("unchecked")
    private static <V> V lookupEffect(
            FunctionSummary<V, V, V> summary,
            String varName, V top) {
        V taint = summary.taintEffects.get(varName);
        if (taint != null) return taint;
        V constV = summary.constEffects.get(varName);
        if (constV != null) return constV;
        V pointsTo = summary.pointsToEffects.get(varName);
        if (pointsTo != null) return pointsTo;
        return top;
    }

    /**
     * Determine whether a var name is "modified after
     * the call" — i.e. whether the caller's state for
     * that var is invalidated by the call. Used by
     * checkers (e.g. R441 BFS) to decide whether a
     * def's fact is still valid at a use after the
     * call.
     */
    public static boolean isModifiedByCall(
            FunctionSummary<?, ?, ?> summary, String varName) {
        return summary != null && summary.modifies.contains(varName);
    }
}
