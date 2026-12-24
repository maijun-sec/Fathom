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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathConditionTaintTransfer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintCrossFunctionAnalyzer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintSourceScanner;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintValue;
import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.TUCatalogEntry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R459 phase 2 step 2c (2026-08-14): production
 * migration of the path-sensitive taint checker
 * (shadow mode).
 *
 * <p>Extends {@link TaintProductionChecker} and
 * adds an opt-in <em>path-sensitive</em> mode that
 * uses {@link PathConditionTaintTransfer} for
 * per-function analysis. The shadow mode emits
 * findings with rule id
 * {@code "TaintPathSensitive"} so they
 * can be filtered independently of
 * {@code "TaintProduction"} (the R460-23
 * production rule id).</p>
 *
 * <h3>What this checker does</h3>
 *
 * <p>For each function, runs the path-sensitive
 * transfer via
 * {@link PathConditionTaintTransfer#analyzePathSensitive}.
 * The result is a per-var set of
 * {@code (TaintValue, PathCondition.Range)} pairs
 * (one per path). At every sink call (the
 * {@code user_system} / {@code user_popen} / etc.
 * family), the checker asks whether any path-fact
 * has TAINTED taint; if so, emit a finding.</p>
 *
 * <p>Phase 2 step 2c is the <em>framework</em>
 * phase. The Z3 path-feasibility query (phase 2
 * step 2b) is not yet integrated; the checker
 * reports a finding whenever a TAINTED path-fact
 * is reachable on any path. The cross-function
 * analysis (R460-34 / R460-23 production) is
 * inherited from the parent class — the
 * path-sensitive check is layered on top of the
 * cross-fn analysis for the CWE-606/400 families
 * only.</p>
 *
 * <h3>Opt-in families</h3>
 *
 * <p>The path-sensitive check fires for
 * CWE-606 (unchecked input for loop condition)
 * and CWE-400 (uncontrolled resource
 * consumption) — both have the
 * {@code if (globalFive == 5) { data = RAND(); }
 * } else { data = -1; } use(data);} shape where
 * path-insensitive analysis over-fires on the
 * goodG2B variant.</p>
 */
public class TaintPathSensitiveChecker extends TaintProductionChecker {

    /** CWE families for which the path-sensitive
     *  check is opt-in. These are the families
     *  whose goodG2B / bad disambiguation is
     *  blocked by the 50% P / 100% R test-design
     *  ceiling (R460-30 R606D). */
    public static final Set<String> PATH_SENSITIVE_FAMILIES =
            Set.of("cwe-606", "cwe-400");

    public TaintPathSensitiveChecker() {
        super();
    }

    @Override
    public String id() {
        return "TaintPathSensitive";
    }

    @Override
    public String description() {
        return "R459 framework path-sensitive taint "
                + "(shadow, opt-in for CWE-606/400, "
                + "R459-2 2026-08-14).";
    }

    @Override
    public void initEngine(CheckerContext ctx) {
        super.initEngine(ctx);
        // R459 (2026-08-15): enable the
        // parent's shadowMode so the
        // cross-fn analysis runs (via the
        // parent's checkFunction super call)
        // but no R460-23 findings are
        // emitted. Only the R459 path-
        // sensitive findings (with rule id
        // bu-0903-cwe606-cwe400-r459) are
        // reported. This prevents the
        // parent's R460-23 emit from
        // double-firing when the R459 rule
        // is selected in isolation.
        setShadowMode(true);
    }

    /**
     * Override the checker's per-function check to
     * also run a path-sensitive taint analysis
     * for the CWE-606/400 family. The cross-fn
     * analysis is unchanged (inherited from
     * {@link TaintProductionChecker}).
     *
     * <p>R459-3 (2026-08-14): emit a finding per
     * sink call when the path-sensitive
     * {@link PathConditionTaintTransfer#isSinkReachableWithTaintedPathFact}
     * returns true (i.e. at least one path-fact
     * has TAINTED taint). For goodG2B variants
     * where every path is CLEAN, no finding is
     * emitted (this is the FP reduction vs the
     * path-insensitive union).</p>
     *
     * <p>Findings are emitted with rule id
     * {@code "TaintPathSensitive"} so
     * they can be filtered independently of
     * {@code "TaintProduction"} (the R460-23
     * production rule id).</p>
     */
    @Override
    public void checkFunction(DfaFunctionState fs,
                              FindingReporter reporter) {
        // Run the parent's check first
        // (cross-fn path-insensitive analysis
        // via TaintProductionChecker).
        super.checkFunction(fs, reporter);
        if (fs == null || reporter == null) return;
        TacFunction fn = (TacFunction) fs.function();
        if (fn == null) return;
        // R459 path-sensitive analysis on top of
        // the cross-fn path-insensitive analysis.
        // For CWE-606/400, the path-sensitive
        // results reduce the goodG2B FP rate.
        PathConditionTaintTransfer psTransfer =
                new PathConditionTaintTransfer();
        Map<TacOperand.TacVar, TaintValue> sourceInit =
                TaintSourceScanner.scan(
                        fn,
                        TaintSourceScanner.defaultSources());
        Map<String, Set<PathConditionTaintTransfer.PathFact>> r =
                psTransfer.analyzePathSensitive(fn, sourceInit);
        if (r == null || r.isEmpty()) {
            return;
        }
        // R459-3: walk the function for sink calls
        // and emit a finding per (sink call,
        // TAINTED path-fact) pair. The sink
        // family is the same as the R460-23
        // production's `taint.sinks` (queried via
        // the public SinkFamilyRegistry).
        Set<String> sinks = SinkFamilyRegistry.defaults()
                .family("taint.sinks");
        if (sinks == null || sinks.isEmpty()) {
            return;
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) {
                    continue;
                }
                if (!(call.function()
                        instanceof TacOperand.TacVar calleeTv)) {
                    continue;
                }
                String calleeName = calleeTv.name();
                if (calleeName == null) continue;
                // Strip SSA _N suffix.
                int idx = calleeName.length() - 1;
                while (idx >= 0
                        && Character.isDigit(calleeName.charAt(idx))) {
                    idx--;
                }
                String bareName = calleeName.substring(0, idx + 1);
                if (bareName.endsWith("_")) {
                    bareName = bareName.substring(0,
                            bareName.length() - 1);
                }
                if (!sinks.contains(bareName)) {
                    continue;
                }
                // For each argument, look up the
                // path-fact set and check for
                // TAINTED. R459-4 (2026-08-15):
                // use lookupPathFactsWithBase so
                // we also check the base var if
                // the arg is a derived temp.
                for (TacOperand arg : call.arguments()) {
                    if (!(arg instanceof TacOperand.TacVar argTv)) {
                        continue;
                    }
                    Set<PathConditionTaintTransfer.PathFact>
                            argFacts = psTransfer.lookupPathFactsWithBase(
                                    argTv.name(), r);
                    if (argFacts == null || argFacts.isEmpty()) {
                        continue;
                    }
                    boolean anyTainted = false;
                    for (PathConditionTaintTransfer.PathFact pf
                            : argFacts) {
                        if (pf.value != null
                                && pf.value.isTainted()) {
                            anyTainted = true;
                            break;
                        }
                    }
                    if (!anyTainted) continue;
                    // Emit a path-sensitive finding.
                    Finding f = new Finding(
                            Finding.Kind.TAINT_FLOW,
                            Finding.Severity.HIGH,
                            "R459 path-sensitive taint: "
                                    + bareName
                                    + " reached with TAINTED data "
                                    + "on at least one path (arg "
                                    + argTv.name() + ")",
                            fn, ins, null, null,
                            "TaintPathSensitive");
                    reporter.report(f);
                }
            }
        }
    }
}
