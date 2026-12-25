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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.*;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.dfa.analyze.CommonKinds;
import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AddressOfResolver;
import io.github.maijunsec.fathom.dfa.analyze.pointer.HeapModel;
import io.github.maijunsec.fathom.dfa.analyze.pointer.LiveVariable;
import io.github.maijunsec.fathom.dfa.analyze.pointer.MemoryOps;
import io.github.maijunsec.fathom.dfa.analyze.pointer.ParamUses;
import io.github.maijunsec.fathom.reporter.format.Severity;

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
 *       {@link #buildInterProcFreesMap}: for every call site of the
 *       current function whose callee frees one of its own
 *       parameters, the <em>caller-side</em> variable passed as that
 *       argument is recorded in {@link #interProcFreesByFunction}
 *       together with the call instruction, which is where the free
 *       happens.</li>
 * </ol>
 *
 * <h3>R269: why the inter-procedural summary is bound to the call site</h3>
 *
 * <p>A {@link TacOperand.TacVar} carries no function scope: it is
 * {@code (name, version, type, globalVersion)}. Two variables in two
 * different functions that share a name, a version and a type are
 * therefore the <em>same record</em> and compare equal. Keying the
 * summary by the callee's own variable made every caller-side local
 * that happened to share the name collide with it. On Juliet's
 * {@code CWE416_Use_After_Free__malloc_free_int_43} the callee's
 * {@code data} (version 1, type {@code int*}) collided with the
 * caller's unrelated {@code data} local of the same shape, so a
 * function that only <em>passes</em> the pointer to a freeing callee
 * and never uses it afterwards was reported as a use after
 * free.</p>
 *
 * <p>Binding at the call site fixes both halves of the problem: the
 * key is the caller's own variable, and the free has a position (the
 * call instruction), so a use only counts when it comes
 * <em>after</em> the call.</p>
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

    /** The detector's id, and the built-in rule's id. A rule that
     *  stands for the built-in rule carries its own id but is this
     *  detector, so the two names are one constant. */
    public static final String DETECTOR_ID = "UseAfterFree";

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

    /** {@code TacFunction -> { TacVar -> list of (callee, call instruction) }}.
     *  R269: the key is the <em>caller-side</em> variable that the
     *  call site passes as an argument of a parameter the callee
     *  frees, and the value carries the call instruction — that is
     *  where the free happens from the caller's point of view. */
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
    //
    // R269: the cached summary is keyed by the callee's
    // <em>parameter name</em> — the call site needs to know which
    // argument position corresponds to a parameter the callee
    // frees, and the name is the only thing that links the two.
    //
    // R438: the summary is no longer one frame deep. The cache is
    // keyed by the callee's <em>global function id</em>, and the
    // value is the set of that function's parameter names which it
    // frees — directly or through the functions it calls.
    private final java.util.concurrent.ConcurrentHashMap<GlobalFunctionId, Set<String>>
            freedParamsByCallee = new java.util.concurrent.ConcurrentHashMap<>();

    /** R438: the names the TAC uses for a release. C {@code free(p)}
     *  lowers to a call named {@code free_0}, C++ {@code delete p}
     *  lowers to a {@link TacInstruction.Free}. R269 kept the list
     *  in two places; R438 needs it in three (the direct summary
     *  and the closure), so it lives here once. */
    private static final java.util.Set<String> FREE_CALL_NAMES = java.util.Set.of(
            "free", "free_0", "_free",
            "delete", "operator delete", "operator delete[]");

    /** R439: {@code GlobalFunctionId -> does the callee release the value
     *  it returns?}. The answer is a property of the callee, so it is
     *  kept; the double-free checker asks the same question for the
     *  same reason. */
    private final java.util.concurrent.ConcurrentHashMap<GlobalFunctionId, Boolean>
            releasesReturnedMemo = new java.util.concurrent.ConcurrentHashMap<>();

    /** R439: how many copies deep the walk that follows the value a
     *  call produced goes. A chain longer than this is cut off. */
    private static final int RETURNED_FREED_DEPTH = 4;

    /** R6.M4: lazy heap model, used to verify that the freed pointer and
     *  the current use pointer reference the same heap allocation. Two
     *  pointers to disjoint alloc sites are NOT aliased — freeing one
     *  and using the other is not a use-after-free. Built on the first
     *  {@code checkState} call. */
    private HeapModel heapModel;
    private boolean heapModelBuilt = false;

    /** R440: {@code TacFunction -> the producer map of the function}.
     *  The address shaped use needs it: an address is often wrapped -
     *  {@code (char *)&data[0]} - and the wrapper has to be followed
     *  back to the address underneath. */
    private final Map<TacFunction, Map<String, TacInstruction>> addressProducers = new LinkedHashMap<>();

    /** R440: {@code TacFunction -> the live variable of a name}. An
     *  address carries its object by BASE NAME - no SSA version - so
     *  the version has to be found at the point of the use. */
    private final Map<TacFunction, LiveVariable> liveVariables = new LinkedHashMap<>();

    /** R441: {@code TacInstruction -> the callee of that call}. The
     *  address of a pointer variable is only a defect when the callee
     *  READS the pointer out of it, and that is a question about the
     *  callee. */
    private final Map<TacInstruction, GlobalFunctionId> calleeByCall = new LinkedHashMap<>();

    /** R441: {@code GlobalFunctionId -> the parameters whose read-out
     *  value the callee USES}. The answer is a property of the callee's
     *  own body, so it is kept. */
    private final java.util.concurrent.ConcurrentHashMap<GlobalFunctionId, Set<Integer>>
            usedReadParamsMemo = new java.util.concurrent.ConcurrentHashMap<>();

    public UseAfterFreeChecker() {
        declareKinds(freedKind, pointerUseKind);
    }

    @Override public String id() { return DETECTOR_ID; }

    /**
     * The detector's id. A rule that stands for this rule - a MISRA
     * section reported by this detector - is the same detector under a
     * different rule id, and the inherited refinement has to apply to
     * it too.
     */
    @Override public String detectorId() { return DETECTOR_ID; }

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
        // "Is this path one of mine?" is asked of the DETECTOR, not of
        // the rule id: a rule that stands for this rule (a MISRA
        // section reported by this detector) carries its own id and
        // would otherwise be answered "no" - which silently skips the
        // whole refinement for that rule.
        if (!detectorId().equals(path.checker().detectorId())) {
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

        // R440: the two tables the address shaped use needs.  Both are
        // built here, before the instruction walk, so the walk only
        // reads them.
        addressProducers.put(fn, AddressOfResolver.producerMap(fn));
        liveVariables.put(fn, LiveVariable.of(fn, insnIdx));

        // R441: the callee of every call site of this function, so the
        // walk can ask the callee what it does with the argument.
        GlobalCallGraph cg = fs.callGraph();
        if (cg != null && fs.functionId() != null) {
            for (CallSite cs : cg.callSitesFrom(fs.functionId())) {
                if (cs.callInstruction() == null) continue;   // synthetic
                calleeByCall.put(cs.callInstruction(), cs.callee());
            }
        }

        // The TAC builder lowers C `free(p)` as a Call whose
        // callee name is the literal string "free_0" (or "free");
        // C++ `delete p` becomes TacInstruction.Free. Accept
        // both forms.
        java.util.Set<String> freeCall = FREE_CALL_NAMES;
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
        // R370: a merge carries the freedom of what it merges.  The
        // freedom is a property of the VALUE, and a merge produces a
        // new value out of the values that arrive at it - so a merge
        // of a freed value and a live one is a value that may already
        // be freed.
        propagateFreesThroughMerges(fn, localFrees);
        freesByFunction.put(fn, localFrees);

        // Inter-procedural: for every call site whose callee frees one
        // of its own parameters, the caller-side variable passed as
        // that argument is recorded as freed by the call.
        Map<TacOperand.TacVar, List<InterProcFree>> inter =
                buildInterProcFreesMap(fn, fs);
        // R439: and for every call whose result is already released, the
        // caller-side variables that hold that result are recorded as
        // released too.
        for (Map.Entry<TacOperand.TacVar, List<InterProcFree>> e :
                buildReturnedFreedMap(fn, fs).entrySet()) {
            inter.computeIfAbsent(e.getKey(), k -> new java.util.ArrayList<>())
                    .addAll(e.getValue());
        }
        interProcFreesByFunction.put(fn, inter);
    }

    /**
     * R439: the calls whose result is already released.
     *
     * <p>A callee that frees a pointer and then returns it hands the
     * caller a pointer that no longer names live memory.  The release
     * happened <em>inside</em> the callee, so the call graph is the
     * only place that knows it - and the caller's use of the value is a
     * use after free.</p>
     *
     * <p>The question "does the callee release the value it returns?" is
     * asked by the shared reader {@link MemoryOps#releasesReturnedValue};
     * the double-free checker asks it for the same reason, and the two
     * must not answer it differently.</p>
     *
     * <p>The value the call produced reaches the caller's variables
     * through copies, and every copy holds it - so every one of them is
     * a released value.  The reader that follows the copies is
     * {@link MemoryOps#holdersOf}.</p>
     */
    private Map<TacOperand.TacVar, List<InterProcFree>> buildReturnedFreedMap(
            TacFunction fn, DfaFunctionState fs) {
        Map<TacOperand.TacVar, List<InterProcFree>> out = new LinkedHashMap<>();
        GlobalCallGraph cg = fs.callGraph();
        if (cg == null || fs.functionId() == null) return out;
        Map<String, List<TacInstruction>> uses = MemoryOps.sourceUses(fn);
        for (CallSite cs : cg.callSitesFrom(fs.functionId())) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;   // synthetic call site
            TacFunction callee = fs.store().function(cs.callee()).orElse(null);
            if (callee == null || callee == fn) continue;
            if (!releasesReturnedValue(cs.callee(), callee)) continue;
            TacOperand target = MemoryOps.targetOf(callIns);
            if (!(target instanceof TacOperand.TacVar tv)) continue;
            // The value the call produced is already released.
            out.computeIfAbsent(tv, k -> new java.util.ArrayList<>())
                    .add(new InterProcFree(cs.callee(), callIns));
            // And so is every copy of it.
            for (MemoryOps.Holder h : MemoryOps.holdersOf(fn, tv, uses,
                    RETURNED_FREED_DEPTH)) {
                out.computeIfAbsent(h.var(), k -> new java.util.ArrayList<>())
                        .add(new InterProcFree(cs.callee(), h.definedBy()));
            }
        }
        return out;
    }

    /**
     * R439: does the callee release the value it returns? The answer is
     * a property of the callee, so it is kept.
     */
    private boolean releasesReturnedValue(GlobalFunctionId fid, TacFunction callee) {
        Boolean known = releasesReturnedMemo.get(fid);
        if (known != null) return known;
        boolean answer = MemoryOps.releasesReturnedValue(callee);
        releasesReturnedMemo.put(fid, answer);
        return answer;
    }

    /**
     * R370: give every merge the freedom of the values that arrive at
     * it.
     *
     * <p>The freed set is keyed by the SSA version of a variable, and a
     * branch that assigns to a variable produces a <em>new</em> version
     * at the merge.  The free and the use therefore sit on two
     * different variables, and a checker that only asks "is this
     * variable in the freed set" never sees the connection - which is
     * why every control-flow variant of the Juliet use-after-free
     * family was silent while the straight-line one was not.</p>
     *
     * <p>Two things decide whether a merge inherits a free:</p>
     * <ul>
     *   <li>the incoming edge has to be <em>live</em> - an edge a
     *       constant condition never takes carries no value, so it
     *       cannot say anything about the merged value;</li>
     *   <li>the free has to have happened <em>on the way</em> to that
     *       edge: the block the free sits in must be able to reach the
     *       edge's predecessor block.</li>
     * </ul>
     *
     * <p>The result is a may-analysis: a merge of a freed value and a
     * live one is "maybe freed", and a use of it is reported.  The
     * quiet twin of every cell is the same program without the
     * free.</p>
     */
    private static void propagateFreesThroughMerges(
            TacFunction fn,
            Map<TacOperand.TacVar, TacInstruction> frees) {
        CfgLiveness live = CfgLiveness.of(fn);
        boolean changed = true;
        // The SSA versions form a DAG, so the propagation terminates;
        // the bound is only a safety net.
        int guard = 0;
        while (changed && guard++ < 64) {
            changed = false;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Phi phi)) continue;
                    if (!(phi.target() instanceof TacOperand.TacVar tv)) continue;
                    if (frees.containsKey(tv)) continue;
                    TacInstruction free = freedIncoming(live, phi, frees);
                    if (free != null) {
                        frees.put(tv, free);
                        changed = true;
                    }
                }
            }
        }
    }

    /**
     * R370: the free a merge inherits, or null when it inherits none.
     *
     * @param live  the liveness reader of the function
     * @param phi   the merge
     * @param frees the frees known so far, keyed by the SSA version
     */
    private static TacInstruction freedIncoming(
            CfgLiveness live,
            TacInstruction.Phi phi,
            Map<TacOperand.TacVar, TacInstruction> frees) {
        for (TacInstruction.Phi.Incoming inc : live.liveIncoming(phi)) {
            if (!(inc.source() instanceof TacOperand.TacVar src)) continue;
            TacInstruction free = frees.get(src);
            if (free == null) continue;
            String freeBlock = live.blockOf(free);
            String pred = inc.predecessorLabel();
            // The free has to have happened on the way to this edge.
            if (freeBlock != null && pred != null
                    && !live.canReach(freeBlock, pred)) {
                continue;
            }
            return free;
        }
        return null;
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
        // (const / TacConst); those are not freed candidates - with one
        // exception: R440, an operand that carries an ADDRESS names a
        // place inside an object, and that object may have been
        // released.  Both readings are tried, and each one is silent
        // when it does not apply.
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
        if (addr != null) {
            checkUseOfOperand(s, addr, -1);
        }
        if (ins instanceof TacInstruction.Call call) {
            List<TacOperand> args = call.arguments();
            for (int i = 0; i < args.size(); i++) {
                checkUseOfOperand(s, args.get(i), i);
            }
        } else if (ins instanceof TacInstruction.Invoke inv) {
            List<TacOperand> args = inv.arguments();
            for (int i = 0; i < args.size(); i++) {
                checkUseOfOperand(s, args.get(i), i);
            }
        }
    }

    /**
     * R440: a use of a pointer, or of an address that reaches through
     * one.
     *
     * <p>The operand of a use is either the pointer itself or an
     * address - and the two are different shapes, so they are read
     * differently.</p>
     *
     * @param argIndex the position of the operand among the arguments
     */
    private void checkUseOfOperand(DfaState s, TacOperand arg, int argIndex) {
        if (arg instanceof TacOperand.TacVar tv) {
            checkUseOfTacVar(s, tv);
        }
        checkUseOfAddress(s, arg, argIndex);
    }

    /**
     * R440: a use that reaches into an object through an ADDRESS.
     *
     * <p>{@code printStructLine(&data[0])} reads the block that
     * {@code data} points at, and the operand the IR carries is the
     * address - not the pointer.  A checker that only reads the
     * variable operands sees no use at all, and the flow that reads
     * memory that was released stays silent: the Juliet families
     * {@code malloc_free_struct} and {@code new_delete_array_struct}
     * are exactly that shape, and their non-array twin
     * ({@code printStructLine(data)}) was reported all along.</p>
     *
     * <p>The address may also be carried by a variable - {@code char
     * *q = &data[0]; use(q);} - and then the operand is a pointer whose
     * designation is a place inside the object.  That is the same
     * question one step later, so the producer chain is followed back
     * to the address underneath.</p>
     *
     * <p>The address has to name a place INSIDE the object the pointer
     * reaches: {@code &p[0]} and {@code &p->field} do, and they touch
     * the released block.  {@code &p} does not - it names the pointer's
     * own slot, and that slot survives the release of the block it
     * pointed at.  The address constant says which of the two it is:
     * the member path is empty for the slot and not empty for a place
     * inside.</p>
     *
     * <p>The address names its object by base name only - the IR's
     * address constant carries no SSA version - so the version is the
     * one the name has at the use, which is what the live-variable
     * reader answers.  The rest of the check - was that version
     * released, is the use after the release, was it given a new value
     * since - is the check the variable shaped use already makes.</p>
     */
    private void checkUseOfAddress(DfaState s, TacOperand arg, int argIndex) {
        TacFunction fn = s.functionState().function();
        TacOperand.AddressOf leaf = AddressOfResolver.addressLeaf(
                arg, addressProducers.get(fn));
        if (leaf == null) return;
        LiveVariable live = liveVariables.get(fn);
        if (live == null) return;
        if (leaf.memberPath().isEmpty()) {
            // The address names the SLOT of the variable, not a place
            // inside it.  The slot survives the release of the block it
            // pointed at, so reading the slot is not a use of the
            // block - but handing the slot to a callee that READS the
            // pointer out of it and USES it is.
            checkUseOfSlot(s, leaf, live, argIndex);
            return;
        }
        TacOperand.TacVar tv = live.at(leaf.baseName(), s.instruction());
        if (tv == null) return;
        checkUseOfTacVar(s, tv);
    }

    /**
     * R441: a call that hands over the SLOT of a released pointer.
     *
     * <p>{@code badSink(&data)} hands the callee a slot, not the
     * pointer.  The slot holds the pointer the caller released, and a
     * callee that reads the pointer out of the slot and USES it reads
     * released memory.  The finding belongs to the caller - it is the
     * caller that combined the release with the hand-over - and it
     * belongs to the call, because that is where the two halves meet.</p>
     *
     * <p>A callee that reads the slot and stops there never touches
     * the block, so the call is not a defect; the reader that decides
     * this is {@link ParamUses#usedReadParams}.</p>
     */
    private void checkUseOfSlot(DfaState s, TacOperand.AddressOf leaf,
                                LiveVariable live, int argIndex) {
        if (argIndex < 0) return;   // not a call argument
        GlobalFunctionId calleeId = calleeByCall.get(s.instruction());
        if (calleeId == null) return;
        TacFunction callee = s.functionState().store().function(calleeId).orElse(null);
        if (callee == null) return;
        if (!usedReadParams(calleeId, callee).contains(argIndex)) return;
        TacOperand.TacVar tv = live.at(leaf.baseName(), s.instruction());
        if (tv == null) return;
        checkUseOfTacVar(s, tv);
    }

    /**
     * R441: the parameters whose read-out value the callee uses. The
     * answer is a property of the callee's own body, so it is kept.
     */
    private Set<Integer> usedReadParams(GlobalFunctionId fid, TacFunction callee) {
        Set<Integer> known = usedReadParamsMemo.get(fid);
        if (known != null) return known;
        Set<Integer> answer = ParamUses.usedReadParams(callee);
        usedReadParamsMemo.put(fid, answer);
        return answer;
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
        List<InterProcFree> interList = inter != null ? inter.get(tv) : null;
        boolean freedInterProc = interList != null && !interList.isEmpty();
        if (!freedLocally && !freedInterProc) return;

        // The local free has a position too: a use at or before the
        // free instruction is not a use after free (the typical case
        // is `*(data + 99) = '\0'` appearing before `free(data)`).
        // The very rare curIdx == null case (a synthesised state) is
        // handled conservatively and keeps the finding.
        if (freedLocally && insnIdx != null) {
            Integer freeIdx = insnIdx.get(localFree);
            Integer curIdx = insnIdx.get(s.instruction());
            if (curIdx != null && freeIdx != null && curIdx <= freeIdx) {
                return;
            }
        }

        // R269: the inter-procedural free has a position too — it
        // happens at the call instruction that passed the pointer to
        // the freeing callee. A use at or before that call is not a
        // use after free; the argument of the call itself is the
        // natural example (that is exactly the Juliet
        // `goodB2G` pattern: pass the pointer to a callee that frees
        // it, then never touch it again).
        if (freedInterProc && insnIdx != null) {
            Integer curIdx = insnIdx.get(s.instruction());
            boolean anyAfter = false;
            for (InterProcFree ipf : interList) {
                Integer freeIdx = insnIdx.get(ipf.callAt());
                // curIdx / freeIdx == null means the position is
                // unknown (a synthesised state); stay conservative
                // and treat the free as having happened already.
                if (freeIdx == null || curIdx == null || curIdx > freeIdx) {
                    anyAfter = true;
                    break;
                }
            }
            if (!anyAfter) return;
        }

        // R6.M4: before reporting USE_AFTER_FREE, verify that the
        // dereferenced pointer and the heap allocation are the same.
        // isHeapAlloc is conservative: an empty points-to set -> true
        // (could be heap, treat as heap to avoid missing UAFs). It
        // only returns false when the var is explicitly non-heap (e.g.
        // all points-to entries are stack / variable addresses).
        ensureHeapModel(s);
        if (heapModel != null && !heapModel.isHeapAlloc(
                s.functionState().functionId(), tv)) {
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
        } else {
            // R269: the inter-procedural free is anchored to the call
            // instruction; a reallocation after that call makes the
            // later use safe.
            for (InterProcFree ipf : interList) {
                if (isReallocatedAfter(s.functionState().function(), ipf.callAt(), tv, insnIdx)) {
                    return;
                }
            }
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

    /**
     * R269: build the inter-procedural free summary by walking the
     * <em>call sites</em> of {@code fn} rather than the callees that
     * happen to be reachable.
     *
     * <p>For every call site, the callee body is asked which of its
     * own parameters it frees. When the parameter at position
     * {@code i} is freed and the caller passes a variable as argument
     * {@code i}, that caller-side variable is freed by this call, and
     * the call instruction is the position at which the free
     * happens.</p>
     *
     * <p>The pre-R269 version keyed the summary by the callee's own
     * variable and collected the summary of every reachable callee.
     * Both halves were unsound: a {@link TacOperand.TacVar} has no
     * function scope, so the callee's {@code data} and an unrelated
     * caller-side local {@code data} of the same shape are the same
     * record; and a callee that was merely reachable — never called
     * with this variable — still contributed its summary.</p>
     */
    private Map<TacOperand.TacVar, List<InterProcFree>> buildInterProcFreesMap(
            TacFunction fn, DfaFunctionState fs) {
        Map<TacOperand.TacVar, List<InterProcFree>> out = new LinkedHashMap<>();
        GlobalCallGraph cg = fs.callGraph();
        if (cg == null || fs.functionId() == null) return out;
        for (CallSite cs : cg.callSitesFrom(fs.functionId())) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;   // synthetic call site
            TacFunction callee = fs.store().function(cs.callee()).orElse(null);
            if (callee == null || callee == fn) continue;
            // R438: the summary is the CLOSURE over the call graph —
            // a callee that frees a parameter through a function it
            // calls frees it just as directly as one that frees it
            // itself.
            Set<String> freedParams = freedParamsOf(cs.callee(), callee,
                    fs.store(), cg, new java.util.LinkedHashSet<>());
            if (freedParams.isEmpty()) continue;
            List<TacOperand> args = argumentsOf(callIns);
            List<TacOperand.TacVar> params = callee.parameters();
            for (int i = 0; i < params.size() && i < args.size(); i++) {
                if (!freedParams.contains(params.get(i).name())) continue;
                if (args.get(i) instanceof TacOperand.TacVar v) {
                    out.computeIfAbsent(v, kk -> new java.util.ArrayList<>())
                            .add(new InterProcFree(cs.callee(), callIns));
                }
            }
        }
        return out;
    }

    /**
     * R438: the parameters a function frees — directly, or through the
     * functions it calls.
     *
     * <p>R269's summary scanned the callee's <em>own</em> body for a
     * {@link TacInstruction.Free} or a {@code free(...)} call.  That
     * is one frame deep, so a chain like
     * {@code caller -> release -> drop -> free} produced an <em>empty</em>
     * summary for {@code release}: the pointer was freed, but the
     * summary that was supposed to carry the fact one level up the
     * chain did not know it.  The caller's use of the pointer after
     * {@code release(p)} was therefore never a use after free.</p>
     *
     * <p>The closure is the fixed point of two rules:</p>
     * <ul>
     *   <li>a function frees a parameter it frees itself;</li>
     *   <li>a function frees a parameter it hands to a function that
     *       frees <em>that</em> parameter — the hand-over is matched
     *       <em>by position</em> (argument {@code i} to parameter
     *       {@code i}), and the hand-over has to be of one of the
     *       caller's own parameters, matched by name <em>and</em>
     *       version.</li>
     * </ul>
     *
     * <p>The recursion is bounded by {@code inProgress}: a function
     * already on the stack contributes only its direct frees, and the
     * partial answer is not memoized.  A cycle therefore costs
     * precision — it can only ever under-report, never invent a
     * free.</p>
     */
    private Set<String> freedParamsOf(GlobalFunctionId fid,
                                      TacFunction body,
                                      GlobalTACStore store,
                                      GlobalCallGraph cg,
                                      Set<GlobalFunctionId> inProgress) {
        Set<String> memo = freedParamsByCallee.get(fid);
        if (memo != null) return memo;
        Set<String> out = new LinkedHashSet<>(directFreedParamNames(body));
        if (!inProgress.add(fid)) return out;   // cycle: direct frees only
        for (CallSite cs : cg.callSitesFrom(fid)) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;        // synthetic call site
            if (inProgress.contains(cs.callee())) continue;   // cycle
            TacFunction calleeBody = store.function(cs.callee()).orElse(null);
            if (calleeBody == null) continue;     // library / indirect callee
            Set<String> calleeFreed = freedParamsOf(cs.callee(), calleeBody,
                    store, cg, inProgress);
            if (calleeFreed.isEmpty()) continue;
            List<TacOperand> args = argumentsOf(callIns);
            List<TacOperand.TacVar> calleeParams = calleeBody.parameters();
            List<TacOperand.TacVar> callerParams = body.parameters();
            for (int i = 0; i < calleeParams.size() && i < args.size(); i++) {
                if (!calleeFreed.contains(calleeParams.get(i).name())) continue;
                if (!(args.get(i) instanceof TacOperand.TacVar v)) continue;
                // The hand-over must be of one of the CALLER's own
                // parameters.  A local that happens to share the name
                // is a different variable and must not make the
                // caller's parameter look freed.
                for (TacOperand.TacVar p : callerParams) {
                    if (p.name().equals(v.name()) && p.version() == v.version()) {
                        out.add(p.name());
                        break;
                    }
                }
            }
        }
        inProgress.remove(fid);
        Set<String> frozen = java.util.Collections.unmodifiableSet(out);
        freedParamsByCallee.put(fid, frozen);
        return frozen;
    }

    /**
     * R269: the argument list of a call-like instruction. A
     * {@code VariadicCall} keeps its fixed arguments and its variadic
     * arguments apart; only the fixed ones map to parameters.
     */
    private static List<TacOperand> argumentsOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Call c) return c.arguments();
        if (ins instanceof TacInstruction.Invoke v) return v.arguments();
        if (ins instanceof TacInstruction.VariadicCall v) return v.fixedArgs();
        return List.of();
    }

    /**
     * R180b+: pre-compute, for one callee body, the map of
     * "parameter name that is freed in this body" → "free
     * instruction". Built once per callee body via
     * {@code computeIfAbsent} and reused by every caller's
     * buildInterProcFreesMap. R269: only names that really are
     * parameters of the callee are kept, so the call site can match
     * an argument position against it.
     *
     * <p>R438: the summary became the CLOSURE over the call graph
     * ({@link #freedParamsOf}); this method is now only its direct
     * half, and it hands back the parameter <em>names</em> rather
     * than the free instructions — the free instruction was never
     * read by any caller of the summary.</p>
     */
    private static Set<String> directFreedParamNames(TacFunction callee) {
        Map<String, TacInstruction> freed = new LinkedHashMap<>();
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Free f
                        && f.operand() instanceof TacOperand.TacVar v) {
                    freed.putIfAbsent(v.name(), ins);
                } else if (ins instanceof TacInstruction.Call c
                        && isFreeCall(c, FREE_CALL_NAMES)
                        && !c.arguments().isEmpty()
                        && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
                    freed.putIfAbsent(cv.name(), ins);
                }
            }
        }
        Set<String> out = new java.util.LinkedHashSet<>();
        for (TacOperand.TacVar p : callee.parameters()) {
            if (freed.containsKey(p.name())) out.add(p.name());
        }
        return out;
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
        // R318: the heap model is the program's, and the engine has
        // already built it - the checker used to build a second copy
        // of the same points-to analysis.
        heapModel = s.functionState().context().programTables().heap();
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

    /** R269: an inter-procedural free of a caller-side variable.
     *  {@code callAt} is the call instruction <em>in the caller</em>
     *  — the point at which the callee frees the pointer it was
     *  handed. */
    private record InterProcFree(GlobalFunctionId callee, TacInstruction callAt) {}
}
