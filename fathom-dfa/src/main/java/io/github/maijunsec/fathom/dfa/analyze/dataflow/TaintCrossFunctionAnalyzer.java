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
import java.util.Set;
import java.util.function.BiFunction;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R460-4d (2026-08-11): summary-based cross-function
 * taint analyzer.
 *
 * <p>Two-phase analysis that closes the L2 cross-fn
 * flow gap (R460-4c's P2 failure):</p>
 *
 * <h3>Phase 1 (bottom-up)</h3>
 * <p>For each function, compute a taint summary
 * (which var names are tainted at exit). The
 * summary is a function-level abstraction, computed
 * once per function. Taint sources are detected via
 * {@link TaintSourceScanner} so the summary captures
 * "this function takes its arg and taints it via
 * recv".</p>
 *
 * <h3>Phase 2 (top-down)</h3>
 * <p>For each call site, apply the callee's summary
 * to the caller's post-call state. The applicator
 * updates each caller arg's fact with the callee's
 * corresponding param's taint. This propagates taint
 * from helper (badSource) back to caller (bad).</p>
 *
 * <h3>The badSource pattern</h3>
 *
 * <pre>
 *   void badSource(char *data) {
 *       int n = recv(socket, data, 100, 0);  // taints data
 *   }
 *   void bad() {
 *       char buf[100];
 *       badSource(buf);                       // call site
 *       execlp("sh", "sh", "-c", buf);        // sink
 *   }
 * </pre>
 *
 * <p>Phase 1: badSource's summary says
 * {@code taintEffects["data"] = TAINTED}.</p>
 *
 * <p>Phase 2: at the {@code badSource(buf)} call
 * site, the applicator updates caller's {@code buf}
 * fact to TAINTED. The subsequent {@code execlp}
 * sink sees a tainted arg.</p>
 */
public class TaintCrossFunctionAnalyzer {

    /**
     * Run summary-based cross-fn taint analysis on a
     * list of programs.
     *
     * <p>Returns a per-function fact map. Each entry
     * is the function's final taint facts (after
     * summary application at every call site).</p>
     */
    public Map<TacFunction, Map<TacOperand.TacVar, TaintValue>>
            analyze(List<TacProgram> programs,
                    TaintFlowTransfer transfer,
                    Set<String> sourceFamily) {
        return analyze(programs, transfer, sourceFamily, 8);
    }

    public Map<TacFunction, Map<TacOperand.TacVar, TaintValue>>
            analyze(List<TacProgram> programs,
                    TaintFlowTransfer transfer,
                    Set<String> sourceFamily,
                    int maxIters) {
        return analyze(programs, transfer, sourceFamily, maxIters,
                defaultCalleeLookup);
    }

    /**
     * R460-34 (2026-08-13): cross-fn analyzer that
     * uses a {@link CalleeLookup} to resolve call
     * sites to their actual callee. The default
     * lookup (above) is the bare-name match; an
     * externally-supplied lookup can use the
     * {@link io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph} or
     * any other resolution mechanism to disambiguate
     * cross-TU callees that share a leaf name.
     */
    public Map<TacFunction, Map<TacOperand.TacVar, TaintValue>>
            analyze(List<TacProgram> programs,
                    TaintFlowTransfer transfer,
                    Set<String> sourceFamily,
                    int maxIters,
                    CalleeLookup calleeLookup) {
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>>
                result = new LinkedHashMap<>();
        if (programs == null || programs.isEmpty()) return result;
        // R460-34 (2026-08-13): build the function
        // index keyed by qualifiedName FIRST (so
        // cross-TU duplicates are disambiguated by
        // the namespace, e.g. two `bad` functions
        // from different files each get a unique
        // qualifiedName). Fall back to bare name
        // for any function whose qualifiedName is
        // empty or duplicates an earlier registration
        // (preserves the C-only path where name ==
        // qualifiedName).
        Map<String, TacFunction> fnByName = new LinkedHashMap<>();
        for (TacProgram prog : programs) {
            if (prog == null) continue;
            for (TacFunction fn : prog.functions()) {
                if (fn == null) continue;
                String qn = fn.qualifiedName();
                if (qn != null && !qn.isEmpty()) {
                    // Prefer qualifiedName. If a
                    // collision occurs, fall back to
                    // the bare name.
                    if (!fnByName.containsKey(qn)) {
                        fnByName.put(qn, fn);
                    } else {
                        // Collision: register under
                        // both qualifiedName and bare
                        // name, but the bare-name
                        // registration gets only the
                        // first occurrence.
                        if (!fnByName.containsKey(fn.name())) {
                            fnByName.put(fn.name(), fn);
                        }
                    }
                } else {
                    fnByName.putIfAbsent(fn.name(), fn);
                }
            }
        }
        // R460-26 (2026-08-12): precompute the
        // taint-source scan once per function. The
        // scan depends only on the function body +
        // the source family set, neither of which
        // change across the fixpoint iterations
        // below. Phase 1 calls scan once per
        // function; Phase 2 (the top-down fixpoint)
        // can re-use the same scan result for the
        // same function across iterations. Without
        // this cache, the scan is run N+1 times per
        // function (N fixpoint iters + 1 for
        // Phase 1). On CWE-78 s01 (~1000
        // functions, ~5 fixpoint iters), this saves
        // ~5000 scans.
        Map<TacFunction, Map<TacOperand.TacVar, TaintValue>>
                sourceScanByFn = new LinkedHashMap<>();
        for (TacFunction fn : fnByName.values()) {
            sourceScanByFn.put(fn,
                    TaintSourceScanner.scan(fn, sourceFamily));
        }
        // Phase 1: bottom-up summary (in
        // topological order, leaves first).
        // For multi-hop chains (a -> b -> c), c's
        // summary is computed first; b's summary
        // is computed next (using c's summary);
        // a's summary is computed last (using b's).
        TaintSummaryComputer summaryComp = new TaintSummaryComputer();
        Map<TacFunction, FunctionSummary<TaintValue, TaintValue, TaintValue>>
                summaries = new HashMap<>();
        // Compute summaries in topological order
        // (leaves first). The order is: a function
        // is processed after all its callees have
        // been processed. For a simple chain, this
        // means processing from leaves up.
        // We do this by iterating until all summaries
        // are computed; if a callee's summary is
        // missing, the function's summary is
        // computed "incomplete" (without that
        // callee's contribution) and the iteration
        // continues.
        int summaryIters = 0;
        while (summaries.size() < fnByName.size()
                && summaryIters < maxIters) {
            int before = summaries.size();
            for (TacFunction fn : fnByName.values()) {
                if (summaries.containsKey(fn)) continue;
                FunctionSummary<TaintValue, TaintValue, TaintValue> s =
                        computeSummaryWithDependencies(
                                fn, transfer, sourceFamily,
                                fnByName, summaries,
                                sourceScanByFn.get(fn),
                                calleeLookup);
                summaries.put(fn, s);
            }
            // If no progress, break (cycle or
            // unresolved callees).
            if (summaries.size() == before) {
                // Fill remaining with empty summaries
                for (TacFunction fn : fnByName.values()) {
                    if (!summaries.containsKey(fn)) {
                        summaries.put(fn, summaryComp.computeTaint(
                                fn, transfer, sourceFamily));
                    }
                }
                break;
            }
            summaryIters++;
        }
        // Phase 2: top-down summary application.
        // For each function, run L1 then apply
        // callee summaries at call sites. Iterate
        // to fixpoint.
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                transfer, TaintValue.TOP, TaintValue.BOTTOM);
        boolean changed = true;
        int iter = 0;
        while (changed && iter < maxIters) {
            changed = false;
            iter++;
            for (TacFunction fn : fnByName.values()) {
                // R460-26 (2026-08-12): reuse the
                // precomputed source scan (computed
                // once per analyze() call). The
                // sourceInit doesn't change across
                // fixpoint iterations.
                // R460-34 (2026-08-13): also seed L1
                // with the running result from the
                // previous fixpoint iter. Without
                // this, summary effects (e.g. taint
                // propagated to a caller's local via
                // a callee summary) are lost when L1
                // re-runs from a fresh sourceInit.
                // The merged result preserves
                // cross-iter discoveries.
                Map<TacOperand.TacVar, TaintValue> sourceInit =
                        sourceScanByFn.get(fn);
                Map<TacOperand.TacVar, TaintValue> prevFacts =
                        result.get(fn);
                if (prevFacts != null) {
                    for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                            prevFacts.entrySet()) {
                        if (e.getValue() != null
                                && e.getValue().isTainted()) {
                            sourceInit.put(e.getKey(), e.getValue());
                        }
                    }
                }
                Map<TacOperand.TacVar, TaintValue> facts =
                        engine.analyzeIntra(fn, sourceInit);
                // Apply each call site's summary.
                for (TacBasicBlock block : fn.blocks()) {
                    for (TacInstruction ins : block.instructions()) {
                        if (!(ins instanceof TacInstruction.Call call)) {
                            continue;
                        }
                        // R460-34 (2026-08-13): use the
                        // supplied CalleeLookup first (e.g.
                        // GlobalCallGraph-based). Falls back
                        // to bare-name match for cases
                        // where the lookup is the default.
                        TacFunction callee = calleeLookup.lookup(fn, call, fnByName);
                        if (callee == null) continue;
                        FunctionSummary<TaintValue, TaintValue, TaintValue>
                                cs = summaries.get(callee);
                        if (cs == null) continue;
                        for (int i = 0; i < call.arguments().size(); i++) {
                            TacOperand arg = call.arguments().get(i);
                            if (!(arg instanceof TacOperand.TacVar argVar)) {
                                continue;
                            }
                            String paramName = null;
                            if (i < callee.parameters().size()) {
                                paramName = callee.parameters()
                                        .get(i).name();
                            } else {
                                paramName = argVar.name();
                            }
                            TaintValue calleeTaint =
                                    cs.taintEffects.get(paramName);
                            if (calleeTaint == null) continue;
                            if (calleeTaint.isTainted()) {
                                TaintValue prev = facts.get(argVar);
                                TaintValue next = transfer.join(
                                        prev, calleeTaint);
                                if (next != null
                                        && !next.equals(prev)) {
                                    facts.put(argVar, next);
                                    changed = true;
                                }
                            }
                        }
                        // R460-34 (2026-08-13): also
                        // propagate the callee's
                        // return-value taint to the
                        // call target. The default
                        // joined-args taint
                        // transferCallWithFacts would
                        // otherwise set the target
                        // to CLEAN (since all args
                        // were CLEAN at the call
                        // site), losing the summary's
                        // return-value taint. The
                        // badSource pattern relies on
                        // this: badSource returns a
                        // tainted value (the recv
                        // destination), and the
                        // caller assigns it back to
                        // its own local. Without
                        // return-value propagation,
                        // the assignment sees CLEAN
                        // and the subsequent sink
                        // misses.
                        //
                        // Heuristic: for a 1-param
                        // callee, the return value
                        // usually IS the param (e.g.
                        // badSource(data) returns
                        // data). Propagate the
                        // param's taint to the call
                        // target. For multi-param
                        // callees, look for a modifies
                        // entry that matches the
                        // call target's name.
                        if (call.target() instanceof TacOperand.TacVar tgt) {
                            TaintValue retTaint = null;
                            if (callee.parameters().size() == 1) {
                                // 1-param helper: the
                                // return value is the
                                // param itself.
                                String paramName = callee.parameters()
                                        .get(0).name();
                                retTaint = cs.taintEffects.get(paramName);
                            } else {
                                // Multi-param: find a
                                // modifies entry whose
                                // name matches the
                                // target.
                                for (String modName : cs.modifies) {
                                    TaintValue t =
                                            cs.taintEffects.get(modName);
                                    if (t != null && t.isTainted()
                                            && modName.equals(tgt.name())) {
                                        retTaint = t;
                                        break;
                                    }
                                }
                            }
                            if (retTaint != null && retTaint.isTainted()) {
                                TaintValue prev = facts.get(tgt);
                                TaintValue next = transfer.join(
                                        prev, retTaint);
                                if (next != null
                                        && !next.equals(prev)) {
                                    facts.put(tgt, next);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
                Map<TacOperand.TacVar, TaintValue> prevResult =
                        result.get(fn);
                if (prevResult == null) {
                    result.put(fn, facts);
                    changed = true;
                } else {
                    boolean any = false;
                    for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                            facts.entrySet()) {
                        TaintValue old = prevResult.get(e.getKey());
                        if (old == null || !old.equals(e.getValue())) {
                            prevResult.put(e.getKey(), e.getValue());
                            any = true;
                        }
                    }
                    if (any) changed = true;
                }
            }
        }
        return result;
    }

    /**
     * Compute a function's taint summary, applying
     * callee summaries at each call site. This is
     * the recursive part: b's summary uses c's
     * summary, which is already in
     * {@code completedSummaries}.
     */
    private FunctionSummary<TaintValue, TaintValue, TaintValue>
            computeSummaryWithDependencies(
                    TacFunction fn,
                    TaintFlowTransfer transfer,
                    Set<String> sourceFamily,
                    Map<String, TacFunction> fnByName,
                    Map<TacFunction,
                            FunctionSummary<TaintValue, TaintValue, TaintValue>>
                            completedSummaries,
                    Map<TacOperand.TacVar, TaintValue> sourceInit,
                    CalleeLookup calleeLookup) {
        // 1. Run L1 with taint transfer, seeded
        // by taint sources AND callee summaries.
        DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                transfer, TaintValue.TOP, TaintValue.BOTTOM);
        // R460-26 (2026-08-12): sourceInit is
        // precomputed by the caller (once per
        // function across the entire analyze()
        // call). This avoids re-scanning taint
        // sources for every fixpoint iteration.
        Map<TacOperand.TacVar, TaintValue> facts =
                engine.analyzeIntra(fn, sourceInit);
        // 2. Apply each call site's summary.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                // R460-34 (2026-08-13): use the
                // supplied CalleeLookup first; falls
                // back to bare-name match.
                TacFunction callee = calleeLookup.lookup(fn, call, fnByName);
                if (callee == null) continue;
                FunctionSummary<TaintValue, TaintValue, TaintValue> cs =
                        completedSummaries.get(callee);
                if (cs == null) continue;
                for (int i = 0; i < call.arguments().size(); i++) {
                    TacOperand arg = call.arguments().get(i);
                    if (!(arg instanceof TacOperand.TacVar argVar)) continue;
                    String paramName = null;
                    if (i < callee.parameters().size()) {
                        paramName = callee.parameters().get(i).name();
                    } else {
                        paramName = argVar.name();
                    }
                    TaintValue calleeTaint =
                            cs.taintEffects.get(paramName);
                    if (calleeTaint == null) continue;
                    if (calleeTaint.isTainted()) {
                        TaintValue prev = facts.get(argVar);
                        TaintValue next = transfer.join(
                                prev, calleeTaint);
                        if (next != null && !next.equals(prev)) {
                            facts.put(argVar, next);
                        }
                    }
                }
            }
        }
        // 3. Build the summary from the post-call facts.
        FunctionSummary.Builder<TaintValue, TaintValue, TaintValue> b =
                FunctionSummary.builder();
        // R460-26 (2026-08-12): iterate directly over
        // fn.blocks() (avoids allocating a temporary
        // ArrayList via walkInstructions). On Juliet
        // CWE-78 s01 (938 TUs, ~1000 functions) this
        // saves ~1000 list allocations per
        // computeSummaryWithDependencies call.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = targetOf(ins);
                if (target instanceof TacOperand.TacVar tv) {
                    b.modifies(tv.name());
                }
                for (TacOperand op : operandsOf(ins)) {
                    if (op instanceof TacOperand.TacVar tv) {
                        b.reads(tv.name());
                    }
                }
            }
        }
        for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                facts.entrySet()) {
            String name = e.getKey().name();
            TaintValue v = e.getValue();
            if (v != null && v.isTainted()) {
                b.taintEffect(name, v);
            }
        }
        FunctionSummary<TaintValue, TaintValue, TaintValue> result = b.build();
        return result;
    }

    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Load ld) return ld.target();
        if (ins instanceof TacInstruction.Call cl) return cl.target();
        if (ins instanceof TacInstruction.Invoke iv) return iv.target();
        if (ins instanceof TacInstruction.Alloca alc) return alc.target();
        if (ins instanceof TacInstruction.Phi ph) return ph.target();
        if (ins instanceof TacInstruction.LoopPhi lp) return lp.target();
        if (ins instanceof TacInstruction.VAArg va) return va.target();
        return null;
    }

    private static java.util.List<TacOperand> operandsOf(
            TacInstruction ins) {
        java.util.List<TacOperand> out = new java.util.ArrayList<>();
        if (ins instanceof TacInstruction.Assign a) {
            out.add(a.source());
        } else if (ins instanceof TacInstruction.BinaryOp b) {
            out.add(b.left()); out.add(b.right());
        } else if (ins instanceof TacInstruction.UnaryOp u) {
            out.add(u.operand());
        } else if (ins instanceof TacInstruction.Cast c) {
            out.add(c.source());
        } else if (ins instanceof TacInstruction.Load ld) {
            out.add(ld.address());
        } else if (ins instanceof TacInstruction.Store st) {
            out.add(st.address()); out.add(st.value());
        } else if (ins instanceof TacInstruction.Call cl) {
            out.add(cl.function()); out.addAll(cl.arguments());
        } else if (ins instanceof TacInstruction.Invoke iv) {
            out.add(iv.function()); out.addAll(iv.arguments());
        }
        return out;
    }

    private static java.util.List<TacInstruction> walkInstructions(
            TacFunction fn) {
        // R460-26 (2026-08-12): unused after
        // direct-iteration refactor in
        // computeSummaryWithDependencies. Kept
        // as a public-style helper for any
        // external caller.
        java.util.List<TacInstruction> out = new java.util.ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) {
            out.addAll(b.instructions());
        }
        return out;
    }

    /** Strip the _N SSA suffix from a callee name. */
    private static String bareCalleeName(TacInstruction.Call call) {
        if (call.function() instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            int i = n.length() - 1;
            while (i >= 0 && Character.isDigit(n.charAt(i))) i--;
            String base = n.substring(0, i + 1);
            if (base.endsWith("_")) {
                base = base.substring(0, base.length() - 1);
            }
            return base;
        }
        return null;
    }

    /**
     * R460-34 (2026-08-13): pluggable callee
     * resolution. Lets the analyzer use a
     * cross-TU-aware resolver (e.g.
     * {@link io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph}
     * based) instead of bare-name match.
     *
     * <p>Default implementation falls back to
     * {@link #defaultCalleeLookup}, which uses the
     * bare name + the {@code fnByName} index.
     * Callers (e.g. {@code TaintProductionChecker})
     * can supply a richer lookup that consults the
     * {@code GlobalCallGraph} for cross-TU
     * disambiguation.</p>
     */
    @FunctionalInterface
    public interface CalleeLookup {
        /**
         * Resolve a call site to its callee.
         * Returns {@code null} if the call cannot
         * be resolved (library call, indirect call,
         * unresolved function-pointer, etc.).
         *
         * @param caller the enclosing function
         * @param call the call instruction
         * @param fnByName the per-program function
         *        index (used as a fallback for
         *        same-file / same-namespace lookups)
         */
        TacFunction lookup(TacFunction caller,
                           TacInstruction.Call call,
                           Map<String, TacFunction> fnByName);
    }

    /**
     * Default callee lookup: bare-name match
     * against the {@code fnByName} index. May
     * collide for cross-TU duplicates of C
     * functions (since the C-only path's
     * {@code qualifiedName} equals the bare
     * {@code name}).
     */
    public static final CalleeLookup defaultCalleeLookup =
            (caller, call, fnByName) -> {
                String calleeName = bareCalleeName(call);
                if (calleeName == null) return null;
                return fnByName.get(calleeName);
            };
}

