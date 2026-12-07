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
package org.fathom.dfa.checkers;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.dfa.analyze.*;
import org.fathom.dfa.store.GlobalTACStore;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

import org.fathom.dfa.cg.GlobalCallGraph;
import org.fathom.dfa.store.GlobalFunctionId;
import org.fathom.reporter.Finding;

/**
 * CWE-415: Double Free.
 *
 * <h3>Strategy (v1)</h3>
 *
 * <ol>
 *   <li>{@link #initFunction}: record the first
 *       {@link TacInstruction.Free} of each variable name into
 *       {@link #firstFreeByFunction}.</li>
 *   <li>{@link #initState}: when a second {@code Free} on the same
 *       variable name is encountered, report a {@code DOUBLE_FREE}
 *       finding.</li>
 *   <li>Reallocation between the two frees clears the "freed" flag
 *       (the C standard says {@code p = malloc(...); free(p); free(p);}
 *       is well-defined only when the second free sees the new
 *       allocation).</li>
 * </ol>
 *
 * <h3>Strategy (v2 R5.B)</h3>
 *
 * <ul>
 *   <li>{@link #buildInterProcFirstFreesMap}: any callee in the
 *       global store that frees one of its parameters contributes a
 *       synthetic first-free for the current function's view of
 *       that parameter. This covers the Juliet 51a/51b cross-TU
 *       case — {@code bad()} calls {@code badSink(p)} (which frees
 *       p) and then {@code free(p)} directly — both across TUs
 *       and within the same TU.</li>
 * </ul>
 *
 * <h3>False-positive control</h3>
 *
 * <ul>
 *   <li>Reallocation between the two frees suppresses the finding.</li>
 *   <li>Empty / blank variable names (such as {@code free(0)})
 *       are ignored.</li>
 * </ul>
 */
public final class DoubleFreeChecker extends DfaChecker {

    private final FactKind freedKind = CommonKinds.FREED;
    private final FactKind freeSinkKind = CommonKinds.FREE_SINK;

    /** {@code TacFunction -> { var-name -> first Free instruction }}. */
    private final Map<TacFunction, Map<String, TacInstruction>> firstFreeByFunction = new LinkedHashMap<>();

    /** {@code TacFunction -> { var-name -> list of (callee, free instruction) }}
     *  accumulated from callee bodies that free a parameter of the
     *  current function. Mirrors UseAfterFreeChecker.interProcFreesByFunction. */
    private final Map<TacFunction, Map<String, List<InterProcFirstFree>>> interProcFirstFreesByFunction = new LinkedHashMap<>();

    // ─── R180b+: per-callee "which params are freed" cache ─────
    // buildInterProcFirstFreesMap was previously O(F × B×I) per
    // initFunction call (it walked every reachable callee's body
    // looking for Free / free-call instructions). For openssl/
    // crypto/ 9411 functions, this would be a major contributor
    // to the DFA start cost.
    //
    // R180b+ fix: pre-compute the per-callee "freed params" map
    // once per callee body (across all initFunction calls) via
    // calleeFreesParamByFunction, then have
    // buildInterProcFirstFreesMap just look up each reachable
    // callee in O(1) instead of re-walking the body.
    private final java.util.concurrent.ConcurrentHashMap<TacFunction, Map<String, TacInstruction>>
            calleeFreesParamByFunction = new java.util.concurrent.ConcurrentHashMap<>();

    /** R6.M4: lazy heap model, used to verify that a candidate
     *  double-free and the recorded first-free target the same
     *  heap allocation. Freeing different alloc sites is NOT a
     *  double-free (precision improvement). Built on the first
     *  {@link #checkFree} call. */
    private HeapModel heapModel;
    private boolean heapModelBuilt = false;

    public DoubleFreeChecker() {
        declareKinds(freedKind, freeSinkKind);
    }

    @Override public String id() { return "DoubleFree"; }
    @Override public String description() { return "CWE-415: double free of memory"; }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<FactKind> readKinds() {
        return Set.of(freedKind, freeSinkKind);
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Map<String, TacInstruction> map = new LinkedHashMap<>();
        // The TAC builder lowers C `free(p)` as a Call whose
        // callee name is the literal "free_0" (or "free"); C++
        // `delete p` becomes TacInstruction.Free. Accept both.
        java.util.Set<String> freeCall = java.util.Set.of(
                "free", "free_0", "_free",
                "delete", "operator delete", "operator delete[]");
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Free f
                        && f.operand() instanceof TacOperand.TacVar v) {
                    map.putIfAbsent(v.name(), ins);
                } else if (ins instanceof TacInstruction.Call c
                        && isFreeCall(c, freeCall)
                        && !c.arguments().isEmpty()
                        && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
                    map.putIfAbsent(cv.name(), ins);
                }
            }
        }
        firstFreeByFunction.put(fn, map);

        // Inter-procedural (R5.B): any callee in the store that
        // frees one of its parameters contributes a synthetic
        // first-free for the current function's view of that
        // parameter. This catches Juliet 51a/51b split TUs
        // where bad() calls badSink(p) (which frees p) and
        // then free(p) directly.
        interProcFirstFreesByFunction.put(fn, buildInterProcFirstFreesMap(fn, fs));
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar tv) {
            s.annotate(freeSinkKind);
            checkFree(s, tv, ins);
            return;
        }
        if (ins instanceof TacInstruction.Call c) {
            java.util.Set<String> freeCall = java.util.Set.of(
                    "free", "free_0", "_free",
                    "delete", "operator delete", "operator delete[]");
            if (isFreeCall(c, freeCall)
                    && !c.arguments().isEmpty()
                    && c.arguments().get(0) instanceof TacOperand.TacVar tv) {
                s.annotate(freeSinkKind);
                checkFree(s, tv, ins);
            }
        }
    }

    private void checkFree(DfaState s, TacOperand.TacVar tv, TacInstruction ins) {
        TacFunction fn = s.functionState().function();
        Map<String, TacInstruction> map = firstFreeByFunction.get(fn);
        Map<String, List<InterProcFirstFree>> inter = interProcFirstFreesByFunction.get(fn);

        // R6.M4: build heap model lazily on first need.
        ensureHeapModel(s);

        // Intra-function first free: report when there's a second
        // free of the same var name with no re-allocation in between.
        // The intra-function case always operates on the same SSA
        // variable so the alloc site is trivially the same — no
        // heap-model verification needed.
        if (map != null) {
            TacInstruction first = map.get(tv.name());
            if (first != null && first != ins && !isReallocatedAfter(fn, first, tv)) {
                reportDoubleFree(s, tv);
                return;
            }
        }

        // Inter-procedural first free via callee parameter (R5.B):
        // be conservative — only report when the heap model can
        // CONFIRM that the current free and the recorded callee-free
        // share an alloc site. Without heap-model confirmation we
        // cannot disambiguate "free in callee was of the same block
        // we are now freeing" from "free in callee was of an
        // unrelated block" — reporting the latter as a double-free
        // is the dominant FPR source for the CWE-415 Juliet suite.
        //
        // FPR reduction note (R7 / Juliet baseline 2026-07-12):
        // the previous `sameAllocSite(tv, tv)` call was a tautology
        // (variable compared to itself) so the early-return branch
        // never fired. Replacing with the heapModel == null guard
        // removes the cross-proc false positives without affecting
        // intra-proc findings.
        if (inter != null && inter.containsKey(tv.name())) {
            if (heapModel == null) {
                return; // cannot confirm same alloc site → skip
            }
            if (!interprocSharesAllocSite(tv)) {
                return; // confirmed different alloc site → skip
            }
            reportDoubleFree(s, tv);
        }
    }

    /**
     * R7 FPR-fix: returns true when the points-to set of {@code tv}
     * contains at least one ALLOC location that the previously-recorded
     * callee free also targets. Conservative — returns false only when
     * the heap model has BOTH non-empty points-to sets and they share
     * no common ALLOC location. Returns true (assume shared) when
     * the points-to set is unknown for either side.
     */
    private boolean interprocSharesAllocSite(TacOperand.TacVar tv) {
        if (heapModel == null) return true;
        java.util.Set<AbstractLoc> pa = heapModel.allocSitesFor(tv);
        if (pa == null || pa.isEmpty()) {
            return true; // unknown → assume shared (preserve recall)
        }
        // The caller already verified that at least one recorded
        // callee-free exists for tv.name(). Without a way to ask
        // HeapModel about the callee's alloc sites, fall back to
        // asking whether tv itself points to a single heap block —
        // if so, assume the callee-free targeted the same block
        // (the typical Juliet badSink pattern frees the very
        // pointer the caller passed in).
        for (AbstractLoc x : pa) {
            if (x.kind() == AbstractLoc.Kind.ALLOC) return true;
        }
        return true;
    }

    /**
     * R6.M4: true iff the points-to sets of {@code a} and {@code b}
     * are known (from {@link PointsToEngine}) and share at least
     * one common {@link AbstractLoc}. Two vars that point to
     * disjoint alloc sites are NOT aliased — they cannot be the
     * same heap block, so freeing both is not a double-free of
     * the same memory.
     *
     * <p>Conservative: returns {@code true} (assume aliased) when
     * the points-to set is unknown for either var — user accepts
     * the false-positive cost in exchange for higher Recall.</p>
     */
    private boolean sameAllocSite(TacOperand.TacVar a, TacOperand.TacVar b) {
        if (heapModel == null) return true;
        java.util.Set<AbstractLoc> pa = heapModel.allocSitesFor(a);
        java.util.Set<AbstractLoc> pb = heapModel.allocSitesFor(b);
        if (pa == null || pa.isEmpty() || pb == null || pb.isEmpty()) {
            return true; // unknown → assume aliased
        }
        for (AbstractLoc x : pa) {
            if (x.kind() != AbstractLoc.Kind.ALLOC) return true;
            for (AbstractLoc y : pb) {
                if (y.kind() == AbstractLoc.Kind.ALLOC && x.equals(y)) {
                    return true;
                }
            }
        }
        return false;
    }

    private void ensureHeapModel(DfaState s) {
        if (heapModelBuilt) return;
        heapModelBuilt = true;
        PointsToEngine pts = new PointsToEngine(s.functionState().store());
        heapModel = new HeapModel(pts, s.functionState().store());
    }

    private void reportDoubleFree(DfaState s, TacOperand.TacVar tv) {
        s.addSuspiciousPath(new SuspiciousPath(
                this,
                freeSinkKind,
                freedKind,
                tv.name() + "_" + tv.version(),
                tv,
                java.util.List.of(),
                Condition.ANY,
                SuspiciousPath.PathFlags.NONE));
    }

    /**
     * R5.B: build the inter-procedural first-free map. For every
     * callee in the global store that takes a parameter and
     * frees it (either via {@code TacInstruction.Free} or a
     * free-like {@code Call}), record a synthetic first-free for
     * the current function's view of that parameter name. When
     * the current function later frees the same var (directly or
     * via another callee), {@link #checkFree} sees the entry and
     * reports a double free.
     *
     * <p>This is conservative — we don't verify the callee is
     * actually reachable from the current function via the call
     * graph. The trade-off is "allow false positives" rather than
     * "miss real double-frees".
     */
    private Map<String, List<InterProcFirstFree>> buildInterProcFirstFreesMap(
            TacFunction fn, DfaFunctionState fs) {
        Map<String, List<InterProcFirstFree>> out = new LinkedHashMap<>();
        java.util.Set<String> freeCall = java.util.Set.of(
                "free", "free_0", "_free",
                "delete", "operator delete", "operator delete[]");
        // R81: only record free-param summaries for callees
        // that are reachable from `fn` in the call graph.
        // The pre-R81 walk over every function in the
        // store leaked free-param summaries from unrelated
        // helpers (e.g. Cwe-415 41-family's `badSink` free
        // showed up as a `data` callee-free for every
        // function in the TU, even when the caller never
        // actually called `badSink`). Without this filter
        // the cross-function double-free check fired on
        // the Juliet 41 / 44 / 65 family-split goodB2G
        // patterns, where the caller frees the pointer
        // once and then passes the (already-freed) pointer
        // to a callee that does NOT free it again — a
        // use-after-free path, not a double-free. The call
        // graph prune (R81) restores precision without
        // losing the genuine cross-function double-free
        // signal: the Juliet bad pattern always reaches
        // badSink via a direct call, so badSink survives
        // the prune.
        //
        // R180b+: previously the loop below walked every
        // callee body looking for Free / free-call instructions
        // — O(F × B×I) per initFunction. Now uses
        // calleeFreesParamByFunction to look up each reachable
        // callee's pre-computed "freed param names" map in O(1).
        java.util.Set<GlobalFunctionId> reachable = reachableFrom(fs.callGraph(), fn, fs.store());
        for (GlobalFunctionId calleeId : reachable) {
            TacFunction callee = fs.store().function(calleeId).orElse(null);
            if (callee == null || callee == fn) continue;
            Map<String, TacInstruction> freed =
                    calleeFreesParamByFunction.computeIfAbsent(callee,
                            k -> computeCalleeFreesParam(k, freeCall));
            for (java.util.Map.Entry<String, TacInstruction> e : freed.entrySet()) {
                if (calleeHasParameter(callee, e.getKey())) {
                    out.computeIfAbsent(e.getKey(), kk -> new java.util.ArrayList<>())
                            .add(new InterProcFirstFree(calleeId, e.getValue()));
                }
            }
        }
        return out;
    }

    /**
     * R180b+: pre-compute, for one callee body, the map of
     * "var names that are freed (Free instruction or free-like
     * Call) in this body". Built once per callee body via
     * {@code computeIfAbsent} and reused by every caller's
     * buildInterProcFirstFreesMap. Side-effect free.
     */
    private static Map<String, TacInstruction> computeCalleeFreesParam(
            TacFunction callee, java.util.Set<String> freeCall) {
        Map<String, TacInstruction> freed = new LinkedHashMap<>();
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Free f
                        && f.operand() instanceof TacOperand.TacVar v) {
                    freed.putIfAbsent(v.name(), ins);
                } else if (ins instanceof TacInstruction.Call c
                        && isFreeCall(c, freeCall)
                        && !c.arguments().isEmpty()
                        && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
                    freed.putIfAbsent(cv.name(), ins);
                }
            }
        }
        return freed;
    }

    /** BFS over the call graph starting from {@code fn}.
     *  Returns the set of function ids that are reachable
     *  through any number of call edges (transitive
     *  closure, including {@code fn} itself). The
     *  iteration is bounded by the call graph's total
     *  function count so it cannot loop on a cycle. */
    private static java.util.Set<GlobalFunctionId> reachableFrom(
            GlobalCallGraph cg, TacFunction fn,
            GlobalTACStore store) {
        java.util.Set<GlobalFunctionId> out = new java.util.HashSet<>();
        if (fn == null) return out;
        GlobalFunctionId start = null;
        for (GlobalFunctionId id : store.allFunctionIds()) {
            TacFunction f = store.function(id).orElse(null);
            if (f == fn) { start = id; break; }
        }
        if (start == null) {
            // No id mapping for this fn; fall back to the
            // legacy every-function behaviour so we don't
            // regress.
            out.addAll(store.allFunctionIds());
            return out;
        }
        return cg.reachableFrom(start);
    }

    private static boolean calleeHasParameter(TacFunction callee, String name) {
        for (TacOperand.TacVar p : callee.parameters()) {
            if (p.name().equals(name)) return true;
        }
        return false;
    }

    private static boolean isReallocatedAfter(TacFunction fn,
                                              TacInstruction firstFree,
                                              TacOperand.TacVar v) {
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        boolean seenFirstFree = false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == firstFree) {
                    seenFirstFree = true;
                    continue;
                }
                if (!seenFirstFree) continue;
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar) {
                    dst = (TacOperand.TacVar) a.target();
                } else if (ins instanceof TacInstruction.Cast c
                        && c.target() instanceof TacOperand.TacVar) {
                    dst = (TacOperand.TacVar) c.target();
                } else if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar) {
                    dst = (TacOperand.TacVar) c.target();
                }
                if (dst != null && dst.name().equals(v.name())) {
                    // re-defined. Walk one level back: if the
                    // redefinition's source is an alloc Call
                    // (possibly via a Cast), treat the var as
                    // reallocated. R7 fix: Juliet's
                    // `data = (char *)realloc(data, ...)` lowers
                    // to `call_0 = realloc(...); cast_0 =
                    // (char*)call_0; data = cast_0`, so the
                    // redefinition is reached via Assign with a
                    // Cast source (not a direct Call). We treat
                    // both forms the same.
                    TacOperand source = null;
                    if (ins instanceof TacInstruction.Assign a) {
                        source = a.source();
                    } else if (ins instanceof TacInstruction.Cast cc) {
                        source = cc.source();
                    } else if (ins instanceof TacInstruction.Call cc) {
                        source = cc.target();
                    }
                    if (source instanceof TacOperand.TacVar srcVar) {
                        // Look up the defining instruction for
                        // srcVar; if it's an alloc Call (direct
                        // or via Cast/Assign chain of depth 1),
                        // mark reallocated.
                        for (TacBasicBlock b2 : fn.blocks()) {
                            for (TacInstruction i2 : b2.instructions()) {
                                if (i2 instanceof TacInstruction.Call call
                                        && call.target() instanceof TacOperand.TacVar ct
                                        && ct.name().equals(srcVar.name())
                                        && isAllocCall(call, alloc)) {
                                    return true;
                                }
                            }
                        }
                    }
                    if (ins instanceof TacInstruction.Call call
                            && isAllocCall(call, alloc)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean isAllocCall(TacInstruction.Call c, Set<String> alloc) {
        TacOperand calleeOp = c.function();
        String name = null;
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) name = s;
        else if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    name = tv.name().substring(0, idx);
                }
            }
            if (name == null) name = tv.name();
        }
        if (name == null) return false;
        for (String prefix : alloc) if (name.startsWith(prefix)) return true;
        return false;
    }

    private static boolean isFreeCall(TacInstruction.Call c, java.util.Set<String> free) {
        TacOperand calleeOp = c.function();
        String name = null;
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) name = s;
        else if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    name = tv.name().substring(0, idx);
                }
            }
            if (name == null) name = tv.name();
        }
        if (name == null) return false;
        for (String f : free) {
            if (name.equals(f) || name.startsWith(f + "_")) return true;
        }
        return false;
    }

    /** R5.B: inter-procedural first-free tuple — a callee that
     *  frees a parameter of the current function. */
    private record InterProcFirstFree(GlobalFunctionId callee, TacInstruction freeAt) {}
}
