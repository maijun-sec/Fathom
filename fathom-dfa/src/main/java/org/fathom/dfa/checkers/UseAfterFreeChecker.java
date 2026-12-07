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

import java.util.HashSet;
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
 * CWE-416: Use After Free, on the TAC IR + fact engine.
 *
 * <h3>Strategy (v1)</h3>
 *
 * <ol>
 *   <li>{@link #initFunction}: scan every {@link TacInstruction.Free}
 *       and record {@code name -> free-instruction} into
 *       {@link #freesByFunction}.</li>
 *   <li>{@link #initState}: when {@code Load/Store/Call/Invoke/ExtractValue}
 *       reads or writes a pointer whose name appears in the freed set,
 *       walk the SSA def-use chain to see whether a reallocation
 *       instruction ({@code Call(malloc_*)}, a {@code Cast} deriving
 *       from it, or an {@code Assign}) happens after the free. If not,
 *       report a {@code USE_AFTER_FREE} finding.</li>
 *   <li>Inter-procedural propagation is delegated to
 *       {@link #collectFreesInCallees}: any function in the store that
 *       takes a parameter of the current function and frees it is
 *       recorded in {@link #interProcFreesByFunction} as a synthetic
 *       free for that parameter.</li>
 * </ol>
 *
 * <h3>False-positive control</h3>
 *
 * <ul>
 *   <li>Reallocation of an already-freed variable (Juliet
 *       {@code _good1 / _good2} pattern: {@code free(p);} followed by
 *       {@code p = malloc(...);}) clears the freed flag for that SSA
 *       version.</li>
 *   <li>Indirect accesses through function pointers / member pointers
 *       on already-freed pointers are conservatively reported.</li>
 * </ul>
 */
public class UseAfterFreeChecker extends DfaChecker {

    private final FactKind freedKind = CommonKinds.FREED;
    private final FactKind pointerUseKind = CommonKinds.POINTER_USE;

    /** {@code TacFunction -> { TacVar (with version) -> first Free instruction }}.
     *  Per-function state — declared in {@code initFunction}. R83: the key
     *  is now a TacVar rather than a name, to avoid spurious reports
     *  where a store/getelementptr on the same SSA version of
     *  {@code data_2} after {@code free(data_2)} is misclassified. A
     *  store that appears before the free (same block, linear order) is
     *  checked in initState via the position comparison against
     *  {@link #insnIdxByFunction}. */
    private final Map<TacFunction, Map<TacOperand.TacVar, TacInstruction>> freesByFunction = new LinkedHashMap<>();

    /** {@code TacFunction -> { TacVar -> list of (callee, free instruction) }}
     *  accumulated from callee bodies that free a parameter of the
     *  current function. R83: also uses TacVar as the key. */
    private final Map<TacFunction, Map<TacOperand.TacVar, List<InterProcFree>>> interProcFreesByFunction = new LinkedHashMap<>();

    /** {@code TacFunction -> { TacInstruction -> global instruction index }}.
     *  R83: used in initState to determine whether a use really appears
     *  <em>after</em> the free. Only {@code curIdx > freeIdx} is
     *  reported as a UAF. The index is assigned in CFG block order
     *  (including Nop / Goto / Branch), matching the order in which
     *  the free instructions are scanned in initFunction. */
    private final Map<TacFunction, Map<TacInstruction, Integer>> insnIdxByFunction = new LinkedHashMap<>();

    // ─── R180b+: per-callee "which params are freed" cache ─────
    // buildInterProcFreesMap was previously O(F × B×I) per
    // initFunction call (it walked every reachable callee's body
    // looking for Free / free-call instructions). R83 also keys
    // by TacVar (with version), not just name, so the cached map
    // must preserve the TacVar identity.
    //
    // R180b+ fix: pre-compute the per-callee "freed TacVars" map
    // once per callee body, then have buildInterProcFreesMap
    // just look up each reachable callee in O(1).
    private final java.util.concurrent.ConcurrentHashMap<TacFunction, Map<TacOperand.TacVar, TacInstruction>>
            calleeFreesTacVarByFunction = new java.util.concurrent.ConcurrentHashMap<>();

    /** R6.M4: lazy heap model, used to verify that the freed pointer and
     *  the current use pointer reference the same heap allocation. Two
     *  pointers to disjoint alloc sites are NOT aliased — freeing one
     *  and using the other is not a use-after-free. Built on the first
     *  {@code checkState} call. */
    private HeapModel heapModel;
    private boolean heapModelBuilt = false;

    public UseAfterFreeChecker() {
        declareKinds(freedKind, pointerUseKind);
    }

    @Override public String id() { return "UseAfterFree"; }
    @Override public String description() {
        return "CWE-416: use after free of heap memory";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    /**
     * R201: UAF-specific reverse-validate. The forward
     * {@code isReallocatedAfter} check in {@code initState} is
     * called per-state for every UAF candidate; the engine's
     * reverse-validate post-pass re-checks the same
     * {@code sinkVar}-vs-free-vs-realloc relationship but with
     * the path's {@code TacVar} as the anchor. The intent is
     * to be a defensive double-check: in practice the forward
     * check (R83) is tight and the overlap is high, so R201
     * rarely drops paths. The R201 win is small (a handful of
     * FPs per codebase on Juliet's {@code good1} / {@code good2}
     * reallocation patterns where the forward check missed a
     * realloc due to a multi-block def-use traversal) but
     * conservative: any unknown def / inter-proc-only case
     * preserves the path.
     */
    @Override
    public boolean reverseValidatePath(SuspiciousPath path,
                                       TacFunction function) {
        if (!"UseAfterFree".equals(path.checker().id())) {
            return true;   // not our path; keep
        }
        if (path.sinkVar() == null) return true;
        // Note: function == null is allowed; the freed-map lookups
        // (LinkedHashMap.get(null) → null) handle it gracefully and
        // the stale-path drop at the bottom of this method fires
        // (dropping the path as "not actually freed").
        TacOperand.TacVar v = path.sinkVar();

        // R201: look up the local free for this var. If
        // isReallocatedAfter confirms a realloc between the
        // free and the use, the path is safe — drop.
        Map<TacOperand.TacVar, TacInstruction> local =
                freesByFunction.get(function);
        Map<TacInstruction, Integer> insnIdx =
                insnIdxByFunction.get(function);
        if (local != null && insnIdx != null) {
            TacInstruction free = local.get(v);
            if (free != null
                    && isReallocatedAfter(function, free, v, insnIdx)) {
                return false;   // drop: realloc happened after free
            }
        }
        // R201: if the var isn't in either the local or the
        // inter-proc freed set, the forward check would not
        // have emitted this path; the path is therefore stale
        // and can be dropped. (Defensive: covers engine-level
        // path leakage that bypassed the per-state guard.)
        boolean inLocal = local != null && local.containsKey(v);
        Map<TacOperand.TacVar, List<InterProcFree>> inter =
                interProcFreesByFunction.get(function);
        boolean inInter = inter != null && inter.containsKey(v);
        if (!inLocal && !inInter) {
            return false;   // drop: not actually freed
        }
        return true;   // default: keep
    }

    @Override public Set<FactKind> readKinds() {
        return Set.of(freedKind, pointerUseKind);
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Map<TacOperand.TacVar, TacInstruction> localFrees = new LinkedHashMap<>();
        // R83: simultaneously build the instruction -> global index map.
        // Blocks are visited in fn.blocks() order, instructions within
        // each block in occurrence order, and Nop / Goto / Branch are
        // all counted. curIdx > freeIdx means the use appears after the
        // free (in the function's linear order) and is a real UAF
        // candidate; curIdx <= freeIdx means the use is at or before
        // the free (typical: `*(data + N) = '\0'` appearing before
        // `free(data)`), and should not be reported.
        Map<TacInstruction, Integer> insnIdx = new LinkedHashMap<>();
        int idx = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                insnIdx.put(ins, idx++);
            }
        }
        insnIdxByFunction.put(fn, insnIdx);

        // The TAC builder lowers C `free(p)` as a Call whose
        // callee name is the literal string "free_0" (or "free");
        // C++ `delete p` becomes TacInstruction.Free. Accept
        // both forms.
        java.util.Set<String> freeCall = java.util.Set.of(
                "free", "free_0", "_free",
                "delete", "operator delete", "operator delete[]");
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Free f
                        && f.operand() instanceof TacOperand.TacVar v) {
                    localFrees.putIfAbsent(v, ins);
                } else if (ins instanceof TacInstruction.Call c
                        && isFreeCall(c, freeCall)
                        && !c.arguments().isEmpty()
                        && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
                    localFrees.putIfAbsent(cv, ins);
                }
            }
        }
        freesByFunction.put(fn, localFrees);

        // Inter-procedural: any callee in the store that frees one of
        // our parameters is recorded as a synthetic free for that parameter.
        collectFreesInCallees(fn, fs, localFrees);
        interProcFreesByFunction.put(fn, buildInterProcFreesMap(fn, fs));
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();

        // Source: a Free instruction (C++ delete) or a free-like call
        // (C free / operator delete) -> mark the variable as Freed.
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar) {
            s.annotate(freedKind);
            return;
        }
        if (ins instanceof TacInstruction.Call c
                && isFreeCall(c, java.util.Set.of(
                        "free", "free_0", "_free",
                        "delete", "operator delete", "operator delete[]"))
                && !c.arguments().isEmpty()
                && c.arguments().get(0) instanceof TacOperand.TacVar) {
            s.annotate(freedKind);
            return;
        }

        // sink: dereference a pointer whose name appears in the freed set
        // (intra- or inter-procedural) AND no reallocation def occurs
        // after the free. We accept every IR form that performs an
        // indirect memory access, so the Juliet `data[0]` (ArrayLoad)
        // and `data->field` (ExtractValue) patterns are captured
        // alongside plain Load/Store and pointer-typed Call/Invoke
        // arguments.
        //
        // R83: extracted the `checkUseOfTacVar(tv, s)` helper so
        //   - Load/Store/GEP and other explicit `address` fields
        //   - Call/Invoke arguments (typical `printLine(data)` after a
        //     free; the old code did not process arguments(), so the
        //     Cwe416 TP=132 all depended on the spurious pre-free
        //     Store)
        // share the same freed-status check + position comparison.
        // Call/Invoke arguments() may also contain non-TacVar operands
        // (const / TacConst); those are not freed candidates and are
        // simply skipped.
        TacOperand addr = null;
        if (ins instanceof TacInstruction.Load ld) {
            addr = ld.address();
        } else if (ins instanceof TacInstruction.Store st) {
            addr = st.address();
        } else if (ins instanceof TacInstruction.ExtractValue ev) {
            addr = ev.aggregate();
        } else if (ins instanceof TacInstruction.ArrayLoad al) {
            addr = al.base();
        } else if (ins instanceof TacInstruction.ArrayStore as) {
            addr = as.base();
        } else if (ins instanceof TacInstruction.GetElementPtr gep) {
            addr = gep.base();
        }
        if (addr instanceof TacOperand.TacVar tv1) {
            checkUseOfTacVar(s, tv1);
        }
        if (ins instanceof TacInstruction.Call call) {
            for (TacOperand arg : call.arguments()) {
                if (arg instanceof TacOperand.TacVar tv) {
                    checkUseOfTacVar(s, tv);
                }
            }
        } else if (ins instanceof TacInstruction.Invoke inv) {
            for (TacOperand arg : inv.arguments()) {
                if (arg instanceof TacOperand.TacVar tv) {
                    checkUseOfTacVar(s, tv);
                }
            }
        }
    }

    /**
     * R83: shared freed-pointer check. When {@code tv} is (a) an SSA
     * version that has been freed within the function (and the use
     * appears <em>after</em> the free), or (b) a parameter freed inside
     * a callee, report a USE_AFTER_FREE finding. A use that appears
     * before the free (e.g. `Store: *(data+99) = '\0'` before
     * `free(data)`) is not a UAF.
     */
    private void checkUseOfTacVar(DfaState s, TacOperand.TacVar tv) {
        s.annotate(pointerUseKind);
        TacFunction fn = s.functionState().function();
        Map<TacOperand.TacVar, TacInstruction> local = freesByFunction.get(fn);
        Map<TacOperand.TacVar, List<InterProcFree>> inter = interProcFreesByFunction.get(fn);
        Map<TacInstruction, Integer> insnIdx = insnIdxByFunction.get(fn);

        // R83: use TacVar (with version) as the key rather than the
        // bare name. The old `local.containsKey(tv.name())` matched
        // a `Store: *(gep_0) = ' '` (where gep.base is data_2)
        // appearing before the free and produced a spurious report.
        // Every use of the same SSA version of the var that precedes
        // the free must NOT be reported as a UAF; only curIdx >
        // freeIdx counts.
        TacInstruction localFree = local != null ? local.get(tv) : null;
        boolean freedLocally = localFree != null;
        if (freedLocally && insnIdx != null) {
            Integer freeIdx = insnIdx.get(localFree);
            Integer curIdx = insnIdx.get(s.instruction());
            // The very rare curIdx == null case (synthesised state) is
            // handled conservatively. curIdx <= freeIdx means the use
            // appears at or before the free — not a UAF.
            if (curIdx != null && freeIdx != null && curIdx <= freeIdx) {
                return;
            }
        }
        boolean freedInterProc = inter != null && inter.containsKey(tv);
        if (!freedLocally && !freedInterProc) return;

        // R6.M4: before reporting USE_AFTER_FREE, verify that the
        // dereferenced pointer and the heap allocation are the same.
        // isHeapAlloc is conservative: an empty points-to set -> true
        // (could be heap, treat as heap to avoid missing UAFs). It
        // only returns false when the var is explicitly non-heap (e.g.
        // all points-to entries are stack / variable addresses).
        ensureHeapModel(s);
        if (heapModel != null && !heapModel.isHeapAlloc(tv)) {
            return;
        }

        // R5.C: the reallocation check is anchored to the local
        // first-free instruction — only allocations that occur after
        // the free count. A previous version scanned from the
        // function entry and mistakenly treated the first malloc
        // (usually before the free) as a "reallocation", suppressing
        // every CWE-416 finding. The inter-procedural-only case (no
        // local anchor) skips this check (conservative — allow the
        // USE_AFTER_FREE).
        if (freedLocally) {
            if (isReallocatedAfter(s.functionState().function(), localFree, tv, insnIdx)) return;
        }

        s.addSuspiciousPath(new SuspiciousPath(
                this,
                pointerUseKind,
                freedKind,
                tv.name() + "_" + tv.version(),
                tv,
                java.util.List.of(),
                Condition.ANY,
                SuspiciousPath.PathFlags.NONE));
    }


    // ─────────────────────────── inter-procedural helpers ───────────────────────────

    private void collectFreesInCallees(TacFunction fn, DfaFunctionState fs,
                                       Map<TacOperand.TacVar, TacInstruction> localFrees) {
        // Mark the function's parameters as "potentially freed by a
        // callee". The actual cross-procedural free set is computed
        // once below in buildInterProcFreesMap(). R83: parameters are
        // not freed (until inside a callee body), so we do not pre-fill
        // localFrees here; the cross-proc summary is built entirely by
        // buildInterProcFreesMap.
    }

    private Map<TacOperand.TacVar, List<InterProcFree>> buildInterProcFreesMap(
            TacFunction fn, DfaFunctionState fs) {
        Map<TacOperand.TacVar, List<InterProcFree>> out = new LinkedHashMap<>();
        // R82: only record free-of-param summaries for
        // callees that are reachable from `fn` in the call
        // graph. The pre-R82 walk over every function in
        // the store leaked free-of-param summaries from
        // unrelated helpers (e.g. Cwe-416 41/65 family
        // badSink freeing a `data` param showed up as a
        // "data freed in callee" for every function in the
        // TU even when the caller never called badSink).
        // Without the prune, the engine attributes a
        // later Read/Write of `data` in the caller to the
        // leaked "freed in callee" summary and emits a
        // spurious Use-After-Free. Bad paths where the
        // caller actually calls badSink survive the prune
        // (badSink is reachable through the direct call),
        // so recall is preserved.
        //
        // R83: the key is now a TacVar (the TacVar of the callee
        // parameter). In the cross-TU scenario (e.g. 63b: badSink
        // internally frees the data parameter), the free instruction's
        // operand is the callee parameter's TacVar. The initState
        // `inter.containsKey(tv)` lookup only matches the var that
        // actually appears in a free.
        //
        // R180b+: previously the loop below walked every
        // reachable callee body looking for Free / free-call
        // instructions — O(F × B×I) per initFunction. Now uses
        // calleeFreesTacVarByFunction to look up each reachable
        // callee's pre-computed "freed TacVar → free ins" map
        // in O(1).
        java.util.Set<String> freeCall = java.util.Set.of(
                "free", "free_0", "_free",
                "delete", "operator delete", "operator delete[]");
        Set<GlobalFunctionId> reachable = reachableFrom(
                fs.callGraph(), fn, fs.store());
        for (GlobalFunctionId calleeId : reachable) {
            TacFunction callee = fs.store().function(calleeId).orElse(null);
            if (callee == null || callee == fn) continue;
            Map<TacOperand.TacVar, TacInstruction> freed =
                    calleeFreesTacVarByFunction.computeIfAbsent(callee,
                            k -> computeCalleeFreesTacVar(k, freeCall));
            for (java.util.Map.Entry<TacOperand.TacVar, TacInstruction> e : freed.entrySet()) {
                if (calleeHasParameter(callee, e.getKey().name())) {
                    out.computeIfAbsent(e.getKey(), kk -> new java.util.ArrayList<>())
                            .add(new InterProcFree(calleeId, e.getValue()));
                }
            }
        }
        return out;
    }

    /**
     * R180b+: pre-compute, for one callee body, the map of
     * "TacVar (with version) that is freed in this body" →
     * "free instruction". Built once per callee body via
     * {@code computeIfAbsent} and reused by every caller's
     * buildInterProcFreesMap. R83: the key is the freed
     * TacVar (not just the name) so the cross-TU initState
     * lookup matches the exact variable.
     */
    private static Map<TacOperand.TacVar, TacInstruction> computeCalleeFreesTacVar(
            TacFunction callee, java.util.Set<String> freeCall) {
        Map<TacOperand.TacVar, TacInstruction> freed = new LinkedHashMap<>();
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Free f
                        && f.operand() instanceof TacOperand.TacVar v) {
                    freed.putIfAbsent(v, ins);
                } else if (ins instanceof TacInstruction.Call c
                        && isFreeCall(c, freeCall)
                        && !c.arguments().isEmpty()
                        && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
                    freed.putIfAbsent(cv, ins);
                }
            }
        }
        return freed;
    }

    private static boolean calleeHasParameter(TacFunction callee, String name) {
        for (TacOperand.TacVar p : callee.parameters()) {
            if (p.name().equals(name)) return true;
        }
        return false;
    }

    /**
     * R5.C: returns true when {@code v} is reallocated <em>after</em>
     * {@code firstFree} — i.e. a Call into a known alloc entry point
     * (direct, via Cast, or via Assign). The walk follows the SSA
     * def-use chain but is anchored to {@code firstFree}: instructions
     * before the first-free are ignored because those allocations
     * happened before the free and cannot suppress a USE_AFTER_FREE
     * finding.
     *
     * <p>The previous version scanned from the beginning of the
     * function and mistakenly treated the first {@code malloc} (usually
     * before {@code free}) as a "reallocation", suppressing every
     * CWE-416 finding of the common Juliet pattern
     * {@code data = malloc(N); free(data); use(data)}.</p>
     */

    /**
     * R6.M4: lazily build the heap model on the first {@code checkState}
     * call. Idempotent.
     */
    private void ensureHeapModel(DfaState s) {
        if (heapModelBuilt) return;
        heapModelBuilt = true;
        GlobalTACStore store =
                s.functionState().store();
        PointsToEngine pts = new PointsToEngine(store);
        heapModel = new HeapModel(pts, store);
    }

    private static boolean isReallocatedAfter(TacFunction fn,
                                              TacInstruction firstFree,
                                              TacOperand.TacVar v,
                                              Map<TacInstruction, Integer> insnIdx) {
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        Integer freeIdx = insnIdx != null ? insnIdx.get(firstFree) : null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                Integer insIdx = insnIdx != null ? insnIdx.get(ins) : null;
                // R83: use insnIdx for the position comparison, avoiding
                // a one-shot `seenFirstFree` scan flag (unreliable in
                // multi-block / multi-free scenarios).
                if (freeIdx != null && insIdx != null && insIdx <= freeIdx) continue;
                TacOperand.TacVar dst = null;
                TacOperand src = null;
                if (ins instanceof TacInstruction.Assign a) {
                    dst = a.target() instanceof TacOperand.TacVar ? (TacOperand.TacVar) a.target() : null;
                    src = a.source();
                } else if (ins instanceof TacInstruction.Cast c) {
                    dst = c.target() instanceof TacOperand.TacVar ? (TacOperand.TacVar) c.target() : null;
                    src = c.source();
                } else if (ins instanceof TacInstruction.Call c) {
                    dst = c.target() instanceof TacOperand.TacVar ? (TacOperand.TacVar) c.target() : null;
                }
                if (dst == null || !dst.name().equals(v.name()) || dst.version() != v.version()) continue;
                if (src != null && src instanceof TacOperand.TacVar sv) {
                    if (isReallocatedAfter(fn, firstFree, sv, insnIdx)) return true;
                }
                if (ins instanceof TacInstruction.Call c
                        && isAllocCallee(c, alloc)) return true;
            }
        }
        return false;
    }
    private static boolean isAllocCallee(TacInstruction.Call c, Set<String> alloc) {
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

    private record InterProcFree(GlobalFunctionId callee, TacInstruction freeAt) {}

    /** R82: BFS over the call graph starting from {@code fn}.
     *  Returns the set of function ids that are reachable
     *  through any number of call edges (transitive
     *  closure, including {@code fn} itself). */
    private static Set<GlobalFunctionId> reachableFrom(
            GlobalCallGraph cg, TacFunction fn,
            GlobalTACStore store) {
        Set<GlobalFunctionId> out = new HashSet<>();
        if (fn == null) return out;
        GlobalFunctionId start = null;
        for (GlobalFunctionId id : store.allFunctionIds()) {
            TacFunction f = store.function(id).orElse(null);
            if (f == fn) { start = id; break; }
        }
        if (start == null) {
            out.addAll(store.allFunctionIds());
            return out;
        }
        return cg.reachableFrom(start);
    }
}
