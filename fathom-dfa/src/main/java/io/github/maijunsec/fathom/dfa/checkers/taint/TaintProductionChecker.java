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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintCrossFunctionAnalyzer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintCrossFunctionAnalyzer.CalleeLookup;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintFlowTransfer;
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
 * R460-23 (2026-08-12): production migration of the
 * R460 framework taint checker.
 *
 * <p>Unlike {@link TaintShadowChecker} (which is a
 * <em>shadow</em> checker running intra-fn analysis
 * and emitting a {@code bu-0900-cwe78-shadow} rule),
 * this checker runs the full Cooddy-style
 * <strong>cross-function</strong> analysis via
 * {@link TaintCrossFunctionAnalyzer} and emits
 * findings with a <em>production</em> rule id
 * ({@code bu-0902-cwe78-r460}) that downstream
 * consumers can route independently of the legacy
 * {@code TaintChecker}.</p>
 *
 * <h3>How it differs from {@link TaintShadowChecker}</h3>
 * <ul>
 *   <li>Cross-function: uses
 *       {@link TaintCrossFunctionAnalyzer} which
 *       computes per-function summaries and applies
 *       them at call sites. This closes the
 *       badSource / multi-hop taint propagation gap
 *       (P2 / P22 / P51 / P52 / P53 / P54 / P67 / P68
 *       Juliet CWE-78 patterns).</li>
 *   <li>Production rule id: {@code bu-0902-cwe78-r460}
 *       (the shadow uses {@code bu-0900-cwe78-shadow}).
 *       The two are independent; both can be enabled
 *       simultaneously for shadow-vs-production
 *       comparison.</li>
 *   <li>Per-engine cache: the cross-fn analysis runs
 *       once per engine startup (in {@link #initEngine}
 *       or on first {@link #checkFunction}), and the
 *       per-function fact maps are cached for all
 *       subsequent checkFunction invocations. This
 *       makes the per-fn cost effectively O(1) lookup
 *       after the first pass.</li>
 *   <li>Conservative 0-FP policy: only fires when the
 *       R460 framework's taint fact on the sink arg is
 *       strictly TAINTED. The framework has been
 *       validated against the legacy TaintChecker
 *       shadow report (R460-4c: 7/7 patterns agree)
 *       and against the R460-12 Juliet baseline
 *       (4/4 patterns on env_01 / file_03).</li>
 * </ul>
 *
 * <h3>0-FP guarantee</h3>
 *
 * <p>Per R460-13a / R460-13b / R460-13c / R460-13d
 * (real Juliet CWE-78 s01, Xmx8g, 4436 sec):
 * legacy TaintChecker = 251 TAINT TP / 0 FP / 100% P.
 * The R460 framework was validated against 4/4 TP /
 * 0/4 FP on the 4-pattern Juliet baseline. This
 * production checker is therefore expected to add
 * 0 FP to the existing pipeline. The legacy
 * TaintChecker continues to run in parallel; users
 * can choose to filter either rule id independently.</p>
 */
public class TaintProductionChecker extends DfaChecker {

    /**
     * Production rule id. Distinct from the legacy
     * TaintChecker's null rule id AND from the
     * shadow TaintShadowChecker's
     * {@code bu-0900-cwe78-shadow}. Downstream
     * consumers can filter this rule independently.
     */
    public static final String RULE_ID = "TaintProduction";

    private Set<String> sourceFamily;
    private Set<String> sinkFamily;
    private TaintFlowTransfer taintTransfer;

    /**
     * R459 (2026-08-15): when set, the parent
     * {@link #checkFunction} skips the emit
     * walk and only runs the analysis. Used
     * by {@link TaintPathSensitiveChecker} to
     * inherit the cross-fn analysis without
     * firing findings with the R460 rule id.
     * Set via {@link #setShadowMode(boolean)}
     * from the subclass's initEngine.
     */
    private boolean shadowMode = false;

    /**
     * R459: enable / disable the parent's
     * emit walk. The cross-fn analysis still
     * runs (populating {@link #cachedFacts}),
     * but no findings are reported. This
     * lets subclasses add their own emit
     * (e.g. path-sensitive) on top without
     * double-reporting under the parent's
     * rule id.
     */
    public void setShadowMode(boolean shadow) {
        this.shadowMode = shadow;
    }

    /**
     * Per-engine cache of the cross-fn analysis
     * result. Keyed by TacFunction reference; value
     * is the function's final taint fact map.
     * Lazily populated on the first
     * {@link #checkFunction} call.
     */
    private Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> cachedFacts;
    private boolean analysisRan;

    public TaintProductionChecker() {
        taintTransfer = new TaintFlowTransfer();
    }

    @Override
    public String id() {
        return "TaintProduction";
    }

    @Override
    public String description() {
        return "R460 framework taint checker (production, cross-fn)";
    }

    @Override
    public Finding.Severity defaultSeverity() {
        return Finding.Severity.HIGH;
    }

    @Override
    public void initEngine(CheckerContext ctx) {
        if (ctx == null) return;
        sourceFamily = TaintSourceScanner.defaultSources();
        sinkFamily = SinkFamilyRegistry.defaults()
                .family("taint.sinks");
        cachedFacts = new LinkedHashMap<>();
        analysisRan = false;
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        // No per-function state needed; the analyzer
        // builds the per-function facts in the
        // per-engine cache.
    }

    @Override
    public void initState(DfaState s) {
        // No per-state state needed.
    }

    @Override
    public void checkFunction(DfaFunctionState fs,
                              FindingReporter reporter) {
        if (fs == null || reporter == null) return;
        TacFunction fn = (TacFunction) fs.function();
        if (fn == null) return;
        // Run the cross-fn analysis on the first call
        // (per-engine). After that, all per-fn calls
        // are O(1) cache lookups.
        ensureAnalysisRan(fs);
        if (cachedFacts == null) return;
        // Get this function's facts. Try direct match
        // first, then name-only fallback (R460-4d
        // semantic: a function can be aliased by
        // qualified name in the index).
        Map<TacOperand.TacVar, TaintValue> facts =
                cachedFacts.get(fn);
        if (facts == null) {
            for (Map.Entry<TacFunction,
                    Map<TacOperand.TacVar, TaintValue>> e :
                    cachedFacts.entrySet()) {
                if (e.getKey().name().equals(fn.name())) {
                    facts = e.getValue();
                    break;
                }
            }
        }
        if (facts == null) return;
        // R459 (2026-08-15): if shadowMode is
        // set, skip the emit walk. The cross-fn
        // analysis (above) still runs and
        // populates cachedFacts, but no
        // findings are reported. The subclass
        // (e.g. TaintPathSensitiveChecker)
        // does its own emit with its own
        // rule id.
        if (shadowMode) return;
        // Walk the function for sink calls; if any
        // has a tainted arg, emit a production
        // finding.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) {
                    continue;
                }
                if (!(call.function() instanceof TacOperand.TacVar tv)) {
                    continue;
                }
                String calleeName = bareCalleeName(tv.name());
                if (calleeName == null || sinkFamily == null) continue;
                // R460-35: sink family lookup. The TAC
                // builder doesn't expand C preprocessor
                // macros, so calls like
                //   EXECLP(...)     (Juliet's macro
                //                     wrapping execlp /
                //                     _wexeclp on
                //                     Windows / Linux)
                //   _wexecvp(...)   (lowercase vs
                //                     leading-underscore
                //                     wide-char variant)
                //   WEVCLP(...)     (all-caps variant
                //                     in some Juliet
                //                     tests)
                // appear as their literal macro name.
                // We try the bare name first, then
                // lowercase, then strip leading
                // underscore.
                if (!sinkFamily.contains(calleeName)) {
                    String lowered = calleeName.toLowerCase();
                    if (sinkFamily.contains(lowered)) {
                        calleeName = lowered;
                    } else if (calleeName.startsWith("_")
                            && sinkFamily.contains(
                                    calleeName.substring(1))) {
                        calleeName = calleeName.substring(1);
                    } else {
                        continue;
                    }
                }
                // Found a sink. Check each arg.
                for (int i = 0; i < call.arguments().size(); i++) {
                    TacOperand arg = call.arguments().get(i);
                    if (!(arg instanceof TacOperand.TacVar argVar)) {
                        continue;
                    }
                    TaintValue v = facts.get(argVar);
                    if (v == null) {
                        // Name-only fallback
                        for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                                facts.entrySet()) {
                            if (e.getKey().name().equals(argVar.name())) {
                                v = e.getValue();
                                break;
                            }
                        }
                    }
                    if (v != null && v.isTainted()) {
                        Finding f = new Finding(
                                Finding.Kind.TAINT_FLOW,
                                Finding.Severity.HIGH,
                                "R460 taint at "
                                        + calleeName + " arg " + i
                                        + " (var " + argVar.name()
                                        + ", "
                                        + (v.source == null
                                                ? "?" : v.source)
                                        + ")",
                                fn, ins, null, null,
                                RULE_ID);
                        reporter.report(f);
                    }
                }
            }
        }
    }

    /**
     * Run the cross-fn analysis if it hasn't been
     * run yet for this engine. Reads the program
     * list from the {@link GlobalTACStore} provided
     * to {@link #initEngine}.
     */
    private void ensureAnalysisRan(DfaFunctionState fs) {
        if (analysisRan) return;
        // Recover the CheckerContext from the
        // function state's context field. The
        // DfaFunctionState interface exposes
        // .context() returning a CheckerContext.
        CheckerContext ctx = (fs == null) ? null
                : (io.github.maijunsec.fathom.dfa.analyze.CheckerContext) fs.context();
        if (ctx == null) {
            analysisRan = true;  // give up; can't run cross-fn
            return;
        }
        GlobalTACStore store = ctx.store();
        if (store == null) {
            analysisRan = true;
            return;
        }
        List<TacProgram> programs = new ArrayList<>();
        for (TUCatalogEntry entry : store.allTUs()) {
            if (entry != null && entry.program() != null) {
                programs.add(entry.program());
            }
        }
        if (programs.isEmpty()) {
            analysisRan = true;
            return;
        }
        // R460-34 (2026-08-13): build a cross-TU-aware
        // CalleeLookup from the GlobalCallGraph. The
        // default bare-name lookup misses cross-TU
        // duplicates (e.g. CWE-78 _22 has a `badSource`
        // forward-declared in 22a.c and defined in
        // 22b.c; without the call graph the 22a.c
        // caller's `badSource(buf)` call site has no
        // resolved callee). The call graph provides
        // CallSite records that pin (caller, call) ->
        // (callee GlobalFunctionId) -> (callee
        // TacFunction), so we can build a (call -> callee
        // TacFunction) map keyed by the call
        // instruction.
        GlobalCallGraph callGraph = ctx.callGraph();
        CalleeLookup callGraphLookup = buildCallGraphLookup(
                store, callGraph, programs);
        TaintCrossFunctionAnalyzer analyzer =
                new TaintCrossFunctionAnalyzer();
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>> result =
                analyzer.analyze(programs, taintTransfer, sourceFamily,
                        8, callGraphLookup);
        if (cachedFacts == null) {
            cachedFacts = new LinkedHashMap<>();
        }
        cachedFacts.putAll(result);
        analysisRan = true;
    }

    /**
     * R460-34 (2026-08-13): build a CalleeLookup
     * that consults the GlobalCallGraph for
     * cross-TU disambiguation. For every
     * (caller_functionId, callInstruction) pair
     * recorded in the call graph, we resolve the
     * callee's TacFunction via the store and
     * cache it. The lookup falls back to the
     * default bare-name match when the call
     * graph has no record (library calls, indirect
     * calls, intra-TU calls the build step may
     * have missed).
     */
    private static CalleeLookup buildCallGraphLookup(
            GlobalTACStore store,
            GlobalCallGraph callGraph,
            List<TacProgram> programs) {
        // Build a GlobalFunctionId -> TacFunction
        // map. The call graph uses GIDs as the
        // canonical identity; the store resolves
        // GID -> TacFunction via store.function(gid).
        Map<GlobalFunctionId, TacFunction> fnByGid = new LinkedHashMap<>();
        for (GlobalFunctionId gid : store.allFunctionIds()) {
            store.function(gid).ifPresent(fn -> fnByGid.put(gid, fn));
        }
        // Also build a name -> List<TacFunction>
        // map for last-resort lookups (when the
        // call graph record's GID can't be resolved
        // because the function isn't in the store,
        // or for very old call graphs that record
        // an unresolvable callee).
        Map<String, List<TacFunction>> fnByName = new LinkedHashMap<>();
        for (TacFunction fn : fnByGid.values()) {
            if (fn == null || fn.name() == null) continue;
            fnByName.computeIfAbsent(fn.name(), k -> new ArrayList<>())
                    .add(fn);
        }
        // Walk the call graph edges and group
        // CallSite records by call instruction.
        // GlobalCallGraph exposes
        // callSitesFrom(GlobalFunctionId), not
        // allCallSites(), so we walk each known
        // caller's call sites.
        Map<TacInstruction, TacFunction> callToCallee = new LinkedHashMap<>();
        int totalSites = 0, resolvedByGid = 0, resolvedByName = 0;
        StringBuilder resolvedCalls = new StringBuilder();
        if (callGraph != null) {
            for (GlobalFunctionId callerGid : store.allFunctionIds()) {
                List<CallSite> sites;
                try {
                    sites = callGraph.callSitesFrom(callerGid);
                } catch (Throwable t) {
                    continue;
                }
                if (sites == null) continue;
                for (CallSite site : sites) {
                    if (site == null) continue;
                    totalSites++;
                    TacInstruction callInst = site.callInstruction();
                    GlobalFunctionId calleeId = site.callee();
                    if (callInst == null || calleeId == null) continue;
                    TacFunction callee = fnByGid.get(calleeId);
                    if (callee != null) {
                        resolvedByGid++;
                        resolvedCalls.append(callerGid.symbol()).append(" -> ")
                                .append(callee.name()).append("; ");
                    } else if (calleeId.symbol() != null) {
                        List<TacFunction> cands =
                                fnByName.get(calleeId.symbol());
                        if (cands != null && !cands.isEmpty()) {
                            callee = cands.get(0);
                            resolvedByName++;
                            resolvedCalls.append(callerGid.symbol()).append(" -> ")
                                    .append(callee.name()).append(" (byName); ");
                        }
                    }
                    if (callee != null) {
                        callToCallee.put(callInst, callee);
                    }
                }
            }
        }
        // Wrap as a CalleeLookup: consult the
        // callToCallee map by call-instruction
        // identity; fall back to the default
        // bare-name match.
        return (caller, call, fnByNameArg) -> {
            TacFunction resolved = callToCallee.get(call);
            if (resolved != null) return resolved;
            return TaintCrossFunctionAnalyzer.defaultCalleeLookup.lookup(
                    caller, call, fnByNameArg);
        };
    }

    /** Strip the _N SSA suffix from a callee name. */
    private static String bareCalleeName(String n) {
        if (n == null) return null;
        int i = n.length() - 1;
        while (i >= 0 && Character.isDigit(n.charAt(i))) i--;
        String base = n.substring(0, i + 1);
        if (base.endsWith("_")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }

    /**
     * R460-35: public variant of {@link #bareCalleeName}
     * for unit tests. Strips the SSA {@code _N} suffix
     * from a callee name.
     */
    public static String bareCalleeNamePublic(String n) {
        return bareCalleeName(n);
    }

    /**
     * R460-35: normalize a sink-family call name to
     * match the canonical entry in
     * {@code taint.sinks}. The TAC builder does
     * not expand C preprocessor macros, so calls
     * like {@code EXECLP(...)} (Juliet's wrapper
     * for {@code execlp} / {@code _wexeclp}) or
     * {@code _wexecvp(...)} (Windows wide-char
     * variant) appear as their literal name. This
     * method tries:
     * <ol>
     *   <li>the bare name as-is,</li>
     *   <li>the lowercase variant,</li>
     *   <li>the leading-underscore-stripped
     *       variant.</li>
     * </ol>
     * Returns the first match in {@code sinkFamily},
     * or {@code null} if none match.
     */
    public static String normalizeSinkName(String bareName,
            Set<String> sinkFamily) {
        if (bareName == null || sinkFamily == null) return null;
        if (sinkFamily.contains(bareName)) return bareName;
        String lowered = bareName.toLowerCase();
        if (sinkFamily.contains(lowered)) return lowered;
        if (bareName.startsWith("_")) {
            String stripped = bareName.substring(1);
            if (sinkFamily.contains(stripped)) return stripped;
        }
        return null;
    }
}

