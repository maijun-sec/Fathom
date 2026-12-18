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
package org.fathom.dfa.checkers.memory;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.dfa.analyze.*;
import org.fathom.tac.ir.TacAddresses;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

import org.fathom.dfa.cg.CallSite;
import org.fathom.dfa.cg.GlobalCallGraph;
import org.fathom.dfa.store.GlobalFunctionId;
import org.fathom.reporter.Finding;
import org.fathom.dfa.analyze.CommonKinds;
import org.fathom.dfa.analyze.Condition;
import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.analyze.DfaState;
import org.fathom.dfa.analyze.FactKind;
import org.fathom.dfa.analyze.SinkFamilyRegistry;
import org.fathom.dfa.analyze.SuspiciousPath;
import org.fathom.dfa.analyze.pointer.AbstractLoc;
import org.fathom.dfa.analyze.pointer.GlobalVarScopes;
import org.fathom.dfa.analyze.pointer.HeapModel;
import org.fathom.dfa.analyze.pointer.PointsToEngine;
import org.fathom.dfa.analyze.pointer.StorageScopes;
import org.fathom.reporter.format.Severity;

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
 *   <li>any callee in the global store that frees one of its
 *       parameters contributes a synthetic first-free for the current
 *       function's view of that parameter. This covers the Juliet
 *       51a/51b cross-TU case — {@code bad()} calls
 *       {@code badSink(p)} (which frees p) and then {@code free(p)}
 *       directly — both across TUs and within the same TU.</li>
 * </ul>
 *
 * <h3>Strategy (v3 R273): one ordered list of free sites</h3>
 *
 * <p>The R5.B summary is keyed by the <em>callee's</em> parameter
 * name and looked up with the <em>caller's</em> variable name, so the
 * two only meet when they happen to share a name; and neither summary
 * knows which free came first.  A double free whose <em>both</em>
 * halves happen inside a callee — {@code release(p); release(p);}
 * where {@code release} frees its parameter — was therefore
 * invisible, and a double free across a call could be reported twice:
 * once by the order-blind summary and once by an order-aware
 * one.</p>
 *
 * <p>R273 replaces both summaries with one list of <em>free sites</em>
 * per variable name, in the order the frees happen:</p>
 *
 * <ul>
 *   <li>a direct free — a {@code Free} instruction or a free-like
 *       call — is a free of its argument;</li>
 *   <li>a call whose callee frees one of its own parameters is a
 *       free of the caller's variable at that argument position.</li>
 * </ul>
 *
 * <p>The call sites are bound the way {@code UseAfterFreeChecker} has
 * bound them since R269: by the argument position, to the caller's own
 * variable.  The callee's parameter name and the caller's variable
 * name are unrelated, and matching them by name was the accident that
 * made the old summary work at all.</p>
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

    /**
     * R273: {@code TacFunction -> { var-name -> the free sites of that
     *  variable, in the order they happen }}.
     *
     * <p>A free site is a direct free of the variable or a call whose
     *  callee frees the caller's variable at that argument position.
     *  The list is ordered, so "was this variable already freed
     *  <em>before</em> this point" is a question the list can
     *  answer.</p>
     *
     * <p>R303: the list is flat and each site names the <em>variable</em>
     *  it releases, not the name of the variable.  The comparison of
     *  two sites is a question about the <em>object</em> the two
     *  variables hold, because two names for one object have to meet
     *  somewhere - and a name is not an object.  Keying the list by
     *  the name meant that {@code free(q)} and {@code free(p)} never
     *  met, however clearly {@code q} was a copy of {@code p}.</p>
     */
    private final Map<TacFunction, List<FreeSite>> freeSitesByFunction =
            new LinkedHashMap<>();

    /**
     * R303: one free site: where the free happens, and the variable
     * whose object it releases.
     */
    private record FreeSite(TacInstruction at, TacOperand.TacVar freed) { }

    /**
     * R273: {@code TacFunction -> { call instruction -> the caller's
     *  variables that the callee frees at that call }}.
     *
     * <p>The key is the caller's own variable — the one the callee
     *  frees because the caller passed it as the argument of the freed
     *  parameter — and the value carries the call instruction, which is
     *  where the free happens from the caller's point of view.</p>
     */
    private final Map<TacFunction, Map<TacInstruction, List<TacOperand.TacVar>>>
            calleeFreedArgsByFunction = new LinkedHashMap<>();

    /**
     * R273: {@code TacFunction -> { TacInstruction -> its index in the
     *  function's instruction stream }}.  The index is what tells a
     *  free that happened <em>before</em> the current one from a free
     *  that happens after it.
     */
    private final Map<TacFunction, Map<TacInstruction, Integer>>
            insnIdxByFunction = new LinkedHashMap<>();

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
    private final java.util.concurrent.ConcurrentHashMap<TacFunction, Map<Integer, CalleeFree>>
            calleeFreesParamByFunction = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R314: the kinds of release a callee performs on one of its own
     * parameters.
     *
     * <p>The distinction is the level the release reaches.  A callee
     * that frees its parameter releases <em>the parameter</em>; a callee
     * that frees {@code *param} releases <em>what the parameter points
     * at</em>, which is one level deeper, and the caller is the one
     * that owns the object.  Before R314 the summary only knew the
     * first kind, so a helper that released through the caller's
     * pointer was invisible.</p>
     */
    private enum CalleeFree {
        /** The callee releases the parameter itself. */
        DIRECT,
        /** The callee releases what the parameter points at. */
        DEREF
    }

    /**
     * R314: the releases of file-scope objects, over the whole
     * program.
     *
     * <p>A file-scope object has one storage for the whole program, so
     * its release state has to be program-wide too.  The per-function
     * list cannot see that: two functions of two translation units
     * each hold a copy of the state, and each copy says "released
     * once" &mdash; so a global released in both units looked released
     * exactly once.</p>
     *
     * <p>The key is the object's <em>scope</em> key, the same key the
     * taint side uses ({@link GlobalVarScopes}), so a global with
     * external linkage is one object across the program and one with
     * internal linkage is one object per translation unit.</p>
     */
    private final Map<String, List<GlobalRelease>> globalReleases =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R314: one release of a file-scope object.
     *
     * <p>The site id names the release uniquely - the function it
     * happens in and the instruction it happens at - so the same
     * release is never counted twice.</p>
     */
    private record GlobalRelease(String siteId, GlobalFunctionId fid, TacInstruction at) { }

    /**
     * R314: the pairs of releases already reported, so a pair is
     * reported once however often the analysis visits it.
     */
    private final java.util.Set<String> reportedGlobalPairs =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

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
        // R273: the ordered list of free sites, and the two maps the
        // check consults: the call sites whose callee frees one of the
        // caller's variables, and the instruction index that orders the
        // frees of one function against each other.
        //
        // The TAC builder lowers C `free(p)` as a Call whose callee
        // name is the literal "free_0" (or "free"); C++ `delete p`
        // becomes TacInstruction.Free. Both are free sites, and
        // {@link #varNameOfFree} recognises them.
        calleeFreedArgsByFunction.put(fn, buildCalleeFreedArgsMap(fn, fs));
        insnIdxByFunction.put(fn, indexInstructions(fn));
        freeSitesByFunction.put(fn, buildFreeSites(fn));
    }

    /**
     * R273: the instruction index of a function.  The index is assigned
     * in the order the engine walks the function (block order, then
     * instruction order inside the block), which is the order the
     * frees happen in.
     */
    private static Map<TacInstruction, Integer> indexInstructions(TacFunction fn) {
        // R273: an identity map, not a LinkedHashMap.  The instruction
        // records compare by value, so two equal instructions - the
        // nops, two identical calls - share a key and the later one
        // overwrites the earlier one's index.
        Map<TacInstruction, Integer> out =
                new java.util.IdentityHashMap<>();
        int i = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                out.put(ins, i++);
            }
        }
        return out;
    }

    /**
     * R273: the caller's variables that a callee frees.
     *
     * <p>For every call site of {@code fn}, the callee's body is asked
     * which of its own parameters it frees.  When the parameter at
     * position {@code i} is freed and the caller passes a variable as
     * argument {@code i}, that caller-side variable is freed by this
     * call, and the call instruction is the position of the free.</p>
     *
     * <p>Binding at the call site is what makes this precise: the
     * callee's parameter name and the caller's variable name are
     * unrelated, and the R5.B summary's key — the callee's parameter
     * name — only met its lookup key — the caller's variable name —
     * by accident.</p>
     */
    private Map<TacInstruction, List<TacOperand.TacVar>> buildCalleeFreedArgsMap(
            TacFunction fn, DfaFunctionState fs) {
        Map<TacInstruction, List<TacOperand.TacVar>> out = new LinkedHashMap<>();
        GlobalCallGraph cg = fs.callGraph();
        if (cg == null || fs.functionId() == null) return out;
        java.util.Set<String> freeCall = java.util.Set.of(
                "free", "free_0", "_free",
                "delete", "operator delete", "operator delete[]");
        for (CallSite cs : cg.callSitesFrom(fs.functionId())) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;   // synthetic call site
            TacFunction callee = fs.store().function(cs.callee()).orElse(null);
            if (callee == null || callee == fn) continue;
            Map<Integer, CalleeFree> freedParams =
                    calleeFreesParamByFunction.computeIfAbsent(callee,
                            k -> computeCalleeFreesParam(k, freeCall));
            if (freedParams.isEmpty()) continue;
            List<TacOperand> args = argumentsOf(callIns);
            List<TacOperand.TacVar> params = callee.parameters();
            for (int i = 0; i < params.size() && i < args.size(); i++) {
                CalleeFree kind = freedParams.get(i);
                if (kind == null) continue;
                TacOperand arg = args.get(i);
                if (kind == CalleeFree.DIRECT) {
                    if (arg instanceof TacOperand.TacVar v) {
                        out.computeIfAbsent(callIns, kk -> new java.util.ArrayList<>())
                                .add(v);
                    }
                    continue;
                }
                // R314: the callee releases what the parameter points
                // at, so the caller has to have handed over the
                // ADDRESS of one of its own variables - `&block` for a
                // helper that frees `*holder`.  Before R607 the
                // address was a string constant; it is a typed
                // constant now, and this is the one reader of it.
                TacOperand.AddressOf addr = TacAddresses.addressOf(arg);
                if (addr == null || !addr.designatesNamedObject()) continue;
                TacOperand.TacVar v =
                        variableDefinedBefore(fn, addr.baseName(), callIns);
                if (v == null) continue;
                out.computeIfAbsent(callIns, kk -> new java.util.ArrayList<>())
                        .add(v);
            }
        }
        return out;
    }

    /**
     * R273: the argument list of a call-like instruction.  A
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
     * R273: the ordered free sites of every variable of the function.
     *
     * <p>Two kinds of site: the direct frees (passed in as
     * {@code directFrees}) and the calls whose callee frees the
     * caller's variable.  The list is built in the order the
     * instructions appear, so a free that happens before the current
     * one can be told from a free that happens after it.</p>
     *
     * <p>R303: the list is flat and each site carries the variable it
     * releases.  The name of the variable is not enough - the two
     * names of one object have to meet, and they meet on the
     * object.</p>
     */
    private List<FreeSite> buildFreeSites(TacFunction fn) {
        List<FreeSite> out = new java.util.ArrayList<>();
        Map<TacInstruction, List<TacOperand.TacVar>> calleeFreed =
                calleeFreedArgsByFunction.getOrDefault(fn, Map.of());
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar direct = varOfFree(ins);
                if (direct != null) {
                    out.add(new FreeSite(ins, direct));
                }
                for (TacOperand.TacVar v :
                        calleeFreed.getOrDefault(ins, List.of())) {
                    out.add(new FreeSite(ins, v));
                }
            }
        }
        return out;
    }

    /**
     * R273: the name of the variable a free instruction frees, or null
     * when the instruction is not a free.
     *
     * <p>R303: it returns the variable itself rather than its name,
     * because the comparison of two free sites asks about the object
     * the variable holds, and the name says nothing about the
     * object.</p>
     */
    private static TacOperand.TacVar varOfFree(TacInstruction ins) {
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Call c
                && isFreeCall(c, java.util.Set.of(
                        "free", "free_0", "_free",
                        "delete", "operator delete", "operator delete[]"))
                && !c.arguments().isEmpty()
                && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
            return cv;
        }
        return null;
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
                return;
            }
            // R273: the callee frees one of its parameters and the
            // caller passed this variable as that argument.  The call
            // is a free of the variable, so a second free of it is a
            // double free.
            Map<TacInstruction, List<TacOperand.TacVar>> calleeFreed =
                    calleeFreedArgsByFunction.get(s.functionState().function());
            if (calleeFreed == null) return;
            for (TacOperand.TacVar tv : calleeFreed.getOrDefault(ins, List.of())) {
                checkFree(s, tv, ins);
            }
        }
    }

    private void checkFree(DfaState s, TacOperand.TacVar tv, TacInstruction ins) {
        TacFunction fn = s.functionState().function();
        GlobalFunctionId fid = s.functionState().functionId();

        // R6.M4: build heap model lazily on first need.
        ensureHeapModel(s);

        // R314: a file-scope object released in two different
        // functions is released twice.  The per-function list below
        // cannot see that - every function has its own list, and each
        // copy says "released once" - so the program-wide state is
        // consulted here.
        checkGlobalRelease(s, fn, fid, tv, ins);

        // R273: the ordered free sites of this function.  A second
        // free of the same object, with no re-allocation in between,
        // is a double free.  The order matters: a free that happens
        // after the current one is not a double free, and the old
        // order-blind summary could not tell the two apart.
        //
        // R303: the sites are compared by the <em>object</em> they
        // release, not by the name of the variable.  Two names for
        // one object - a copy, or a pointer handed to a helper that
        // frees it - are the same heap block, and releasing both is
        // the double free the name keyed comparison could not see.
        List<FreeSite> sites = freeSitesByFunction.get(fn);
        if (sites == null) return;
        Map<TacInstruction, Integer> idx = insnIdxByFunction.get(fn);
        CfgLiveness cfg = cfgOf(fn);
        for (FreeSite site : sites) {
            if (site.at() == ins) continue;
            if (!isEarlier(site.at(), ins, idx)) continue;
            if (!sameObject(fid, site.freed(), tv)) continue;
            if (isReallocatedAfter(fn, site.at(), tv)) continue;
            // R314: two releases in blocks that can never both run -
            // the two arms of an if/else - are not a double free.
            // Only one of the arms ever executes.
            if (cfg != null && cfg.mutuallyExclusive(
                    cfg.blockOf(site.at()), cfg.blockOf(ins))) {
                continue;
            }
            reportDoubleFree(s, tv);
            return;
        }

    }

    /**
     * R314: the CFG reader of a function, built once per function.
     */
    private final Map<TacFunction, CfgLiveness> cfgByFunction =
            new java.util.concurrent.ConcurrentHashMap<>();

    private CfgLiveness cfgOf(TacFunction fn) {
        if (fn == null) return null;
        return cfgByFunction.computeIfAbsent(fn, CfgLiveness::of);
    }

    /**
     * R314: a file-scope object released in two different functions.
     *
     * <p>The object is named by its scope key - the same key the taint
     * side uses - so a global with external linkage is one object
     * across the program and one with internal linkage is one object
     * per translation unit.</p>
     *
     * <p>A release inside the same function is not this checker's
     * business: the per-function list already sees it, and it knows
     * the order of the releases, which this one cannot.</p>
     */
    private void checkGlobalRelease(DfaState s, TacFunction fn, GlobalFunctionId fid,
            TacOperand.TacVar tv, TacInstruction ins) {
        String scope = globalScopeOf(s, fn, fid, tv);
        if (scope == null) return;
        String siteId = globalSiteId(fid, ins, fn);
        List<GlobalRelease> prior = globalReleases.computeIfAbsent(scope,
                k -> java.util.Collections.synchronizedList(new java.util.ArrayList<>()));
        synchronized (prior) {
            for (GlobalRelease r : prior) {
                if (r.fid().equals(fid)) continue;   // same function
                String pair = scope + "|" + r.siteId() + "|" + siteId;
                if (!reportedGlobalPairs.add(pair)) continue;
                reportDoubleFree(s, tv);
                return;
            }
            prior.add(new GlobalRelease(siteId, fid, ins));
        }
    }

    /**
     * R314: the scope key of the file-scope object the variable
     * denotes, or null when the variable is not a file-scope one.
     */
    private String globalScopeOf(DfaState s, TacFunction fn, GlobalFunctionId fid,
            TacOperand.TacVar tv) {
        if (fn == null || tv == null || fid == null) return null;
        String globalName = fn.globalRefOf(tv);
        if (globalName == null) return null;
        GlobalVarScopes scopes = globalScopes(s);
        if (scopes == null) return null;
        String file = StorageScopes.fileOf(fid);
        if (file == null) return null;
        return scopes.keyOfInFile(globalName, file);
    }

    /** R314: the scope table of the store, built once. */
    private GlobalVarScopes globalScopes;
    private org.fathom.dfa.store.GlobalTACStore globalScopesStore;

    private GlobalVarScopes globalScopes(DfaState s) {
        org.fathom.dfa.store.GlobalTACStore store = s.functionState().store();
        if (store == null) return null;
        if (globalScopes != null && globalScopesStore == store) return globalScopes;
        globalScopes = GlobalVarScopes.of(store);
        globalScopesStore = store;
        return globalScopes;
    }

    /**
     * R314: the id of a release site - the function it happens in and
     * the instruction it happens at.
     */
    private String globalSiteId(GlobalFunctionId fid, TacInstruction ins,
            TacFunction fn) {
        Map<TacInstruction, Integer> idx = insnIdxByFunction.get(fn);
        Integer i = idx == null ? null : idx.get(ins);
        return fid + "#" + (i == null ? "?" : i);
    }

    /**
     * R303: do the two variables hold the same heap object?
     *
     * <p>The question is about the object, not the name.  An object is
     * identified by the allocation site it came from, so two callers'
     * allocations are two objects and two names of one allocation are
     * one object.</p>
     *
     * <p>Two answers, and the second one is the older, weaker
     * one:</p>
     * <ul>
     *   <li>the model <em>shows</em> one object: the two pointers may
     *       hold the same heap block.  This is the answer the round
     *       adds - two names that the model can tie to one block are
     *       one block, whether the names are the same or not;</li>
     *   <li>the two are the same <em>source variable</em>: the name is
     *       what they have in common, and the reallocation guard is
     *       what tells two generations of it apart.</li>
     * </ul>
     *
     * <p>What is deliberately <em>not</em> an answer: "not known".
     * Two different names whose objects the model could not place are
     * two different objects as far as this checker is concerned.
     * Treating an unknown answer as "they may be the same" would say
     * that every release may be a release of every other release in
     * the function - and the Juliet {@code CWE415_..._82} family is
     * the shape that shows it: the buffer is released, and the object
     * the {@code new} expression produced is released, and those are
     * two different blocks.</p>
     */
    private boolean sameObject(GlobalFunctionId fid,
                               TacOperand.TacVar a, TacOperand.TacVar b) {
        if (a == null || b == null) return true;
        // The model shows one object.
        Set<AbstractLoc> objA = heapModel.heapObjectsFor(fid, a);
        Set<AbstractLoc> objB = heapModel.heapObjectsFor(fid, b);
        for (AbstractLoc x : objA) {
            if (objB.contains(x)) return true;
        }
        // The model does not show it, but the two are the same source
        // variable - the name is all they have in common.
        return a.name().equals(b.name());
    }

    /**
     * R273: whether {@code first} comes before {@code second} in the
     * function.  Without an index the answer is "no" — an unknown
     * order is not evidence of a double free.
     */
    private static boolean isEarlier(TacInstruction first, TacInstruction second,
            Map<TacInstruction, Integer> idx) {
        if (idx == null) return false;
        Integer a = idx.get(first);
        Integer b = idx.get(second);
        if (a == null || b == null) return false;
        return a < b;
    }

    /**
     * R303: the two helpers that used to sit here - {@code
     * interprocSharesAllocSite} and {@code sameAllocSite} - are
     * gone.  Both were dead code (nothing called them), and both
     * answered "do these two pointers share an allocation site" with
     * a question the model could not yet ask: the points-to set was
     * keyed by the variable's name alone, so it mixed the two
     * callers' variables of the same name and could not tell one
     * caller's allocation from another's.
     *
     * <p>The question they asked is now {@link #sameObject}, and it is
     * asked with a scope and an object identity that exist.</p>
     */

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
     * R180b+: pre-compute, for one callee body, the map of
     * "which parameters are released (Free instruction or free-like
     * Call) in this body, and at which level". Built once per callee
     * body via {@code computeIfAbsent} and reused by every caller's
     * buildInterProcFirstFreesMap. Side-effect free.
     *
     * <p>R314: the key is the parameter's <em>index</em>, not its
     * name, and the value says whether the callee releases the
     * parameter itself or what the parameter points at.  The name was
     * never the right key - the callee's parameter name and the
     * caller's variable name are unrelated - and it could not say
     * anything about the level either.</p>
     */
    private static Map<Integer, CalleeFree> computeCalleeFreesParam(
            TacFunction callee, java.util.Set<String> freeCall) {
        Map<Integer, CalleeFree> freed = new LinkedHashMap<>();
        List<TacOperand.TacVar> params = callee.parameters();
        if (params == null || params.isEmpty()) return freed;
        // Which parameter does a dereferenced value come from?  A
        // callee that frees `*holder` releases what `holder` points
        // at, so the release reaches one level below the parameter.
        Map<String, Integer> derefOfParam = new java.util.HashMap<>();
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Load ld)) continue;
                if (!(ld.target() instanceof TacOperand.TacVar tv)) continue;
                if (!(ld.address() instanceof TacOperand.TacVar av)) continue;
                Integer pi = paramIndex(params, av);
                if (pi != null) derefOfParam.putIfAbsent(tv.name(), pi);
            }
        }
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar v = varOfFree(ins);
                if (v == null) continue;
                Integer pi = paramIndex(params, v);
                if (pi != null) {
                    freed.putIfAbsent(pi, CalleeFree.DIRECT);
                    continue;
                }
                Integer dpi = derefOfParam.get(v.name());
                if (dpi != null) freed.putIfAbsent(dpi, CalleeFree.DEREF);
            }
        }
        return freed;
    }

    /**
     * R314: the index of the parameter the variable is, or null when it
     * is not a parameter.
     *
     * <p>The SSA identity is the comparison - the name and the version
     * - because the TAC names every call target "call" and tells them
     * apart by version.</p>
     */
    private static Integer paramIndex(List<TacOperand.TacVar> params,
            TacOperand.TacVar v) {
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (p.name().equals(v.name()) && p.version() == v.version()) {
                return i;
            }
        }
        return null;
    }

    /**
     * R314: the caller's own variable of that name, as it stands
     * before the call.
     *
     * <p>The address of a variable names the variable and nothing else
     * - not its version, not its type - so the variable has to be
     * looked up in the caller's body.  The latest definition before
     * the call is the one the call sees.</p>
     */
    private static TacOperand.TacVar variableDefinedBefore(TacFunction fn,
            String name, TacInstruction before) {
        if (fn == null || name == null) return null;
        TacOperand.TacVar best = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == before) return best;
                TacOperand target = targetOf(ins);
                if (target instanceof TacOperand.TacVar tv
                        && tv.name().equals(name)) {
                    best = tv;
                }
            }
        }
        return best;
    }

    /** The variable an instruction defines, or null. */
    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Call c) return c.target();
        return null;
    }

    /**
     * R273: whether the variable is written again - from an
     * allocation - after the first free.  Two generations of one
     * name are two objects, so the second free is not a double free.
     */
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
                    if (source instanceof TacOperand.TacVar srcVar
                            && isAllocSource(fn, srcVar, alloc)) {
                        return true;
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

    /**
     * R273: whether the value a variable holds comes from an
     * allocation.
     *
     * <p>The assignment's source may be the allocation's result
     * directly ({@code p = malloc(n)}) or one cast away — {@code p =
     * (char *)malloc(n)} lowers to a call, a cast and an assignment,
     * so the assignment's source is the cast.  The R7 fix looked for
     * the allocation one level down but never followed the cast, so
     * that shape did not count as a reallocation.</p>
     */
    private static boolean isAllocSource(TacFunction fn, TacOperand.TacVar srcVar,
            Set<String> alloc) {
        TacInstruction def = findDefOf(fn, srcVar);
        if (def instanceof TacInstruction.Call call
                && isAllocCall(call, alloc)) {
            return true;
        }
        if (def instanceof TacInstruction.Cast ca
                && ca.source() instanceof TacOperand.TacVar v2) {
            TacInstruction def2 = findDefOf(fn, v2);
            if (def2 instanceof TacInstruction.Call call2
                    && isAllocCall(call2, alloc)) {
                return true;
            }
        }
        return false;
    }

    /**
     * R273: the instruction that defines a variable, or null when there
     * is none or when there is more than one.
     *
     * <p>The lookup compares the <em>SSA identity</em> — the name and
     * the version — and not the name alone.  The TAC names every call
     * target "call" and tells them apart by version, so a lookup by
     * name is ambiguous: four instructions are called "call", and the
     * definition of the third one is not found at all.</p>
     */
    private static TacInstruction findDefOf(TacFunction fn, TacOperand.TacVar v) {
        TacInstruction found = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                TacOperand target = null;
                if (ins instanceof TacInstruction.Assign a) target = a.target();
                else if (ins instanceof TacInstruction.Cast c) target = c.target();
                else if (ins instanceof TacInstruction.Call c) target = c.target();
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                if (!tv.name().equals(v.name()) || tv.version() != v.version()) {
                    continue;
                }
                if (found != null) return null;   // ambiguous
                found = ins;
            }
        }
        return found;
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

}
