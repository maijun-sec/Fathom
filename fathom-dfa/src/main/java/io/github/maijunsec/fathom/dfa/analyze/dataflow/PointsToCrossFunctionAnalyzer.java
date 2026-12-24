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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R460-21 (2026-08-12): cross-function points-to
 * analyzer.
 *
 * <p>Two-phase analysis (same pattern as
 * {@link TaintCrossFunctionAnalyzer} for taint):</p>
 *
 * <ol>
 *   <li><strong>Bottom-up</strong> (Phase 1): for
 *       each function in the program, compute a
 *       points-to summary. The summary records
 *       (a) the points-to set of the returned
 *       value, (b) the points-to set of each
 *       param at function exit.</li>
 *   <li><strong>Top-down</strong> (Phase 2): at
 *       each call site, apply the callee's
 *       summary to the caller's state:
 *       <ul>
 *         <li>the call's target var gets the
 *             callee's return points-to set;</li>
 *         <li>the caller's argument var is
 *             refined with the callee's param
 *             points-to set (joined via
 *             may-aliasing).</li>
 *       </ul>
 *   </li>
 * </ol>
 *
 * <p>The result is a per-function map of var to
 * points-to set, where call-site propagation has
 * already been applied. The map is suitable for
 * direct consumption by an OOB checker.</p>
 */
public final class PointsToCrossFunctionAnalyzer {

    private PointsToCrossFunctionAnalyzer() {}

    /**
     * Analyze a list of TAC programs cross-function
     * and return the per-function, per-var
     * points-to set map.
     */
    public static Map<TacFunction, Map<TacOperand.TacVar, PointsToSet>>
            analyze(List<TacProgram> programs) {
        Map<TacFunction, Map<TacOperand.TacVar, PointsToSet>> out =
                new LinkedHashMap<>();
        if (programs == null) return out;
        // Phase 1: bottom-up. For each function, run
        // intra + extract summary.
        // R460-34 (2026-08-13): key summaries by
        // qualifiedName so cross-TU duplicates are
        // disambiguated. Same fix as
        // TaintCrossFunctionAnalyzer.fnByName.
        Map<String, FunctionSummary<PointsToSet, PointsToSet, PointsToSet>>
                summaries = new HashMap<>();
        PointsToSummaryComputer computer =
                new PointsToSummaryComputer();
        for (TacProgram prog : programs) {
            for (TacFunction fn : prog.functions()) {
                if (fn == null || fn.name() == null
                        || fn.name().isEmpty()) continue;
                FunctionSummary<PointsToSet, PointsToSet, PointsToSet>
                        s = computer.computePointsToSummary(fn);
                String qn = fn.qualifiedName();
                if (qn != null && !qn.isEmpty()
                        && !qn.equals(fn.name())) {
                    summaries.put(qn, s);
                }
                summaries.putIfAbsent(fn.name(), s);
            }
        }
        // Phase 2: top-down. For each function's
        // call site, apply the callee's summary to
        // the caller's state.
        for (TacProgram prog : programs) {
            for (TacFunction fn : prog.functions()) {
                if (fn == null) continue;
                Map<TacOperand.TacVar, PointsToSet> facts =
                        analyzeOneFn(fn, summaries);
                if (facts != null) out.put(fn, facts);
            }
        }
        return out;
    }

    /**
     * Run intra on one function, then walk its
     * call sites and apply each callee's summary.
     *
     * <p>This is a fixpoint loop. After applying a
     * call's summary (which sets the call target
     * var's fact), the intra analysis must be
     * re-run so that subsequent uses of the call
     * target see the new fact. We iterate until no
     * fact changes (capped at 16 iterations).</p>
     */
    private static Map<TacOperand.TacVar, PointsToSet> analyzeOneFn(
            TacFunction fn,
            Map<String, FunctionSummary<PointsToSet, PointsToSet, PointsToSet>>
                    summaries) {
        Map<TacOperand.TacVar, PointsToSet> facts =
                new LinkedHashMap<>();
        boolean changed = true;
        int safety = 0;
        while (changed && safety++ < 16) {
            changed = false;
            // Intra: get per-var points-to from
            // PointsToTransfer, using the
            // current facts as paramInit.
            PointsToTransfer xfer = new PointsToTransfer();
            DataFlowEngine<PointsToSet> engine = new DataFlowEngine<>(
                    xfer, PointsToSet.UNKNOWN, PointsToSet.BOTTOM);
            Map<TacOperand.TacVar, PointsToSet> newFacts =
                    engine.analyzeIntra(fn, facts);
            // Walk the function's call sites and
            // apply each callee's summary to the
            // new fact map.
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Call call) {
                        if (applyCallSummary(call, newFacts,
                                summaries)) changed = true;
                    } else if (ins instanceof TacInstruction.Invoke iv) {
                        if (applyCallSummary(iv, newFacts,
                                summaries)) changed = true;
                    }
                }
            }
            if (!newFacts.equals(facts)) {
                facts = newFacts;
                changed = true;
            }
        }
        return facts;
    }

    /**
     * Apply a call's callee summary to the caller's
     * post-call state. Returns true if any fact
     * changed (i.e. the summary had an effect).
     */
    private static boolean applyCallSummary(
            TacInstruction call,
            Map<TacOperand.TacVar, PointsToSet> facts,
            Map<String,
                    FunctionSummary<PointsToSet, PointsToSet, PointsToSet>>
                    summaries) {
        boolean anyChange = false;
        TacOperand calleeOp = calleeOperand(call);
        if (!(calleeOp instanceof TacOperand.TacVar calleeVar)) return false;
        String calleeName = stripSsaSuffix(calleeVar.name());
        FunctionSummary<PointsToSet, PointsToSet, PointsToSet>
                summary = summaries.get(calleeName);
        if (summary == null) return false;
        // 1. The call's target var inherits the
        //    callee's return points-to set.
        TacOperand target = callTarget(call);
        if (target instanceof TacOperand.TacVar tv) {
            PointsToSet retPts = summary.pointsToEffects.get(
                    calleeName + "_return");
            if (retPts != null) {
                PointsToSet prev = facts.get(tv);
                if (!retPts.equals(prev)) {
                    facts.put(tv, retPts);
                    anyChange = true;
                }
            }
        }
        // 2. The caller's arg vars (matching the
        //    callee's param names by position) are
        //    refined with the callee's param
        //    points-to sets.
        List<TacOperand> args = callArguments(call);
        for (int i = 0; i < args.size(); i++) {
            TacOperand arg = args.get(i);
            if (!(arg instanceof TacOperand.TacVar argVar)) continue;
            // Callee's i-th param name is typically
            // <param>_0 (SSA version 0). Try a few
            // naming patterns.
            PointsToSet calleePts = lookupCalleeParamPts(
                    summary, i, calleeName);
            if (calleePts != null) {
                PointsToSet current = facts.get(argVar);
                PointsToSet next;
                if (current == null) {
                    next = calleePts;
                } else {
                    // May-alias: union (join) the two
                    // points-to sets. The arg is now
                    // known to also point to what
                    // the callee's param pointed to.
                    next = current.join(current, calleePts);
                }
                if (!next.equals(current)) {
                    facts.put(argVar, next);
                    anyChange = true;
                }
            }
        }
        return anyChange;
    }

    private static TacOperand calleeOperand(TacInstruction call) {
        if (call instanceof TacInstruction.Call c) return c.function();
        if (call instanceof TacInstruction.Invoke iv) return iv.function();
        return null;
    }

    private static TacOperand callTarget(TacInstruction call) {
        if (call instanceof TacInstruction.Call c) return c.target();
        if (call instanceof TacInstruction.Invoke iv) return iv.target();
        return null;
    }

    private static List<TacOperand> callArguments(TacInstruction call) {
        if (call instanceof TacInstruction.Call c) {
            return new ArrayList<>(c.arguments());
        }
        if (call instanceof TacInstruction.Invoke iv) {
            return new ArrayList<>(iv.arguments());
        }
        return new ArrayList<>();
    }

    /**
     * Look up the callee's param points-to set by
     * parameter index. Tries naming patterns
     * {@code <calleeName>_<paramName>_0} and
     * {@code param_<i>}.
     */
    private static PointsToSet lookupCalleeParamPts(
            FunctionSummary<PointsToSet, PointsToSet, PointsToSet> summary,
            int i, String calleeName) {
        // First, try positional: "arg_<i>" or
        // "<calleeName>_<i>".
        PointsToSet p = summary.pointsToEffects.get(
                "arg_" + i);
        if (p != null) return p;
        // Try "param_<i>".
        p = summary.pointsToEffects.get("param_" + i);
        if (p != null) return p;
        return null;
    }

    /**
     * Strip the trailing "_N" SSA version suffix
     * from a var name.
     */
    private static String stripSsaSuffix(String n) {
        int i = n.length() - 1;
        while (i >= 0 && Character.isDigit(n.charAt(i))) i--;
        if (i >= 0 && n.charAt(i) == '_') {
            return n.substring(0, i);
        }
        return n;
    }
}
