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

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;

/**
 * R460 v2 (2026-08-11): per-function summary for
 * summary-based cross-function data flow analysis.
 *
 * <p>A summary captures the <em>observable effects</em>
 * of a function, abstracted from the function's body.
 * The effects are what callers can see: which var names
 * are written (modified), which are read, what taint
 * each var name gets from which source, what const
 * value each param has at entry (or exit), which sink
 * kinds the function has, and the path through the
 * function that produced each effect.</p>
 *
 * <p>Two-phase analysis:
 * <ol>
 *   <li><strong>Bottom-up</strong> (Phase 1): for each
 *       function fn, run intra analysis to compute
 *       summary(fn). Start from leaves (no callees) and
 *       work up the call graph.
 *   <li><strong>Top-down</strong> (Phase 2): at each
 *       call site, use the callee's summary to update
 *       the caller's post-call state. Walk the caller
 *       looking for sink matches against tainted facts.
 *   </li>
 * </ol>
 *
 * <p>The summary is the unit of cross-function
 * communication. There is no fixpoint iteration across
 * functions — the summary is computed once per function
 * (in the bottom-up phase) and applied at every call
 * site (in the top-down phase). This eliminates the
 * pre-call vs post-call ambiguity that the R457 / R459
 * workarounds tried to address.</p>
 *
 * @param <TA> taint domain value type (e.g. {@link TaintValue})
 * @param <TC> const domain value type (e.g. {@link ConstValue})
 * @param <TP> points-to domain value type (e.g. {@link PointsToSet})
 */
public final class FunctionSummary<TA, TC, TP> {

    /** Names of vars written by this function (visible
     *  to callers). Includes vars written via {@code &var}
     *  args, GEP, Store, or call returns stored to vars. */
    public final Set<String> modifies;

    /** Names of vars read by this function. */
    public final Set<String> reads;

    /** For each written-var name, the taint fact that
     *  the var gets after the function returns. Used
     *  by callers to update post-call state. */
    public final Map<String, TA> taintEffects;

    /** For each param name, the const value at function
     *  exit. (Mostly unused for now; reserved for
     *  R91-2-style cross-fn const prop.) */
    public final Map<String, TC> constEffects;

    /** For each param name, the points-to set at function
     *  exit. Used by OOB checkers to track pointer
     *  aliasing across function calls. */
    public final Map<String, TP> pointsToEffects;

    /** Sink kinds reachable from any source within this
     *  function. Used by the top-down phase to skip
     *  functions with no sinks (faster analysis). */
    public final Set<String> sinks;

    /** Per-var name, the path through the function that
     *  produced the var's effect. For reporting. */
    public final Map<String, java.util.List<TacInstruction>>
            effectPaths;

    /** Empty summary. Used as a placeholder for functions
     *  with no observable effects (e.g. leaves that don't
     *  write any var). */
    public FunctionSummary() {
        // Use mutable empty collections so the builder
        // can populate them (unmodifiable empties throw
        // UnsupportedOperationException on .add).
        this.modifies = new java.util.HashSet<>();
        this.reads = new java.util.HashSet<>();
        this.taintEffects = new java.util.HashMap<>();
        this.constEffects = new java.util.HashMap<>();
        this.pointsToEffects = new java.util.HashMap<>();
        this.sinks = new java.util.HashSet<>();
        this.effectPaths = new java.util.HashMap<>();
    }

    /** Builder for mutable construction. */
    public static <TA, TC, TP> Builder<TA, TC, TP> builder() {
        return new Builder<>();
    }

    public static final class Builder<TA, TC, TP> {
        private final Set<String> modifies = new HashSet<>();
        private final Set<String> reads = new HashSet<>();
        private final Map<String, TA> taintEffects = new HashMap<>();
        private final Map<String, TC> constEffects = new HashMap<>();
        private final Map<String, TP> pointsToEffects = new HashMap<>();
        private final Set<String> sinks = new HashSet<>();
        private final Map<String, java.util.List<TacInstruction>>
                effectPaths = new HashMap<>();

        public Builder<TA, TC, TP> modifies(String v) {
            modifies.add(v); return this;
        }
        public Builder<TA, TC, TP> reads(String v) {
            reads.add(v); return this;
        }
        public Builder<TA, TC, TP> taintEffect(
                String v, TA fact) {
            if (fact != null) taintEffects.put(v, fact);
            return this;
        }
        public Builder<TA, TC, TP> constEffect(
                String v, TC fact) {
            if (fact != null) constEffects.put(v, fact);
            return this;
        }
        public Builder<TA, TC, TP> pointsToEffect(
                String v, TP fact) {
            if (fact != null) pointsToEffects.put(v, fact);
            return this;
        }
        public Builder<TA, TC, TP> sink(String s) {
            sinks.add(s); return this;
        }
        public Builder<TA, TC, TP> effectPath(
                String v, java.util.List<TacInstruction> path) {
            if (path != null) effectPaths.put(v, path);
            return this;
        }
        public FunctionSummary<TA, TC, TP> build() {
            FunctionSummary<TA, TC, TP> s = new FunctionSummary<>();
            s.modifies.addAll(modifies);
            s.reads.addAll(reads);
            s.taintEffects.putAll(taintEffects);
            s.constEffects.putAll(constEffects);
            s.pointsToEffects.putAll(pointsToEffects);
            s.sinks.addAll(sinks);
            s.effectPaths.putAll(effectPaths);
            return s;
        }
    }

    @Override
    public String toString() {
        return "Summary{modifies=" + modifies
                + ", taintEffects=" + taintEffects
                + ", sinks=" + sinks + "}";
    }
}
