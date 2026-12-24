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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts;

/**
 * Per-function state. Holds the function body, back-pointers to the global
 * context, and a {@link DfaState} cache (one entry per instruction the analysis
 * actually visited).
 *
 * <p>Phase 1 only wires up the identity fields; Phase 2 adds the per-instruction
 * state map, the suspicious-paths list, and call-graph helpers.</p>
 */
public class DfaFunctionState {

    private final TacFunction function;
    private final GlobalTACStore store;
    private final GlobalCallGraph callGraph;
    private final GlobalFunctionId functionId;
    private final CheckerContext context;

    // R171b: synchronizedMap / synchronizedList so concurrent checker
    // dispatch (initState / checkState / exitState fan-out) can mutate
    // them without CME. Pre-R171b these were single-threaded LinkedHashMap
    // / ArrayList; post-R171b, multiple checkers may write concurrently
    // (e.g. addSuspiciousPath propagates from DfaState.addSuspiciousPath).
    //
    // R340: the map is an IDENTITY map.  The key used to be the
    // instruction's VALUE, and the instructions are records - so two
    // instructions that print the same were one key, and two positions
    // in the function shared ONE state.  Two `delete p` in one
    // function are exactly that: `Free(p, false)` twice, equal by
    // value.  A checker that asks "which instruction am I at?" was
    // told the FIRST one every time, so the second release was never
    // seen as a second release and a C++ double free was invisible.
    // The C shape escaped by accident: two `free(p)` calls differ in
    // their target (`call_3` against `call_4`), so they were two
    // records and two states.
    //
    // The state belongs to a POSITION, not to a value.  The only
    // caller of stateFor is the engine's walk over the instructions of
    // the function, and that walk is over positions.
    private final Map<TacInstruction, DfaState> states =
            Collections.synchronizedMap(new IdentityHashMap<>());
    private final List<SuspiciousPath> suspiciousPaths =
            Collections.synchronizedList(new ArrayList<>());
    /** R33: per-function constant-propagation facts, computed lazily. */
    private ConstantFacts constFacts;

    /**
     * R614: generic per-function scratch cache for checkers that need a
     * per-function index rather than a per-instruction scan.
     *
     * <p>Per-function by construction: exactly one {@code DfaFunctionState}
     * exists per function per engine run (see
     * {@code AnalysisEngine#runFunction}), so a cached index dies with its
     * function and is never shared across functions. The map is a
     * {@link ConcurrentHashMap} so the parallel checker dispatch
     * ({@code --bb-parallel} &rarr; {@code initState} on many worker
     * threads) can read the cached value without extra locking, and
     * {@code computeIfAbsent} guarantees the factory runs once even when
     * several threads ask for the same key at the same time.</p>
     *
     * <p>Pre-R614 the {@code UninitializedReadChecker} answered every
     * "is this variable initialised?" question by re-scanning the whole
     * function body, and the answer recursed through the definition
     * chain &mdash; see {@code UninitializedReadChecker.FnIndex}.</p>
     */
    private final Map<Object, Object> scratch = new ConcurrentHashMap<>();

    /**
     * R614: return the per-function scratch value stored under {@code key},
     * computing it with {@code factory} on first use.
     *
     * @param key     stable key, unique per cache user
     * @param type    expected type, checked before the cast is returned
     * @param factory computes the value on a miss
     */
    public <T> T scratch(String key, Class<T> type, Supplier<T> factory) {
        Object v = scratch.computeIfAbsent(key, k -> factory.get());
        return type.cast(v);
    }

    public DfaFunctionState(TacFunction function,
                            GlobalTACStore store,
                            GlobalCallGraph callGraph,
                            GlobalFunctionId functionId,
                            CheckerContext context) {
        this.function = Objects.requireNonNull(function, "function");
        this.store = Objects.requireNonNull(store, "store");
        this.callGraph = Objects.requireNonNull(callGraph, "callGraph");
        this.functionId = Objects.requireNonNull(functionId, "functionId");
        this.context = Objects.requireNonNull(context, "context");
    }

    public TacFunction function()                    { return function; }
    public GlobalTACStore store()                     { return store; }
    public GlobalCallGraph callGraph()                { return callGraph; }
    public GlobalFunctionId functionId()              { return functionId; }
    public CheckerContext context()                    { return context; }

    /** Get / create the per-instruction state for {@code ins}. */
    public DfaState stateFor(TacInstruction ins) {
        return states.computeIfAbsent(ins, k -> new DfaState(k, this));
    }

    /**
     * Read-only view of every per-instruction state created so far.
     *
     * <p>R340: a snapshot, taken under the map's lock.  The map is an
     * identity map, and the snapshot keeps that: two equal
     * instructions at two positions are two entries.</p>
     */
    public Map<TacInstruction, DfaState> states() {
        synchronized (states) {
            return Collections.unmodifiableMap(new IdentityHashMap<>(states));
        }
    }

    /** Add a suspicious path produced by a checker. */
    public void addSuspiciousPath(SuspiciousPath path) {
        suspiciousPaths.add(path);
    }

    /** Read-only view of all suspicious paths accumulated so far. */
    public List<SuspiciousPath> suspiciousPaths() {
        return Collections.unmodifiableList(suspiciousPaths);
    }

    /** Look up the callee's function body via the call graph. */
    public Optional<TacFunction> resolveCallee(GlobalFunctionId calleeId) {
        return store.function(calleeId);
    }

    /**
     * R33: per-function constant-propagation facts. Computed and cached on the
     * first call; subsequent calls just read. The most expensive fixpoint
     * analysis only runs once per function.
     */
    public ConstantFacts constFacts() {
        if (constFacts == null) {
            constFacts = ConstantFacts.of(function);
        }
        return constFacts;
    }
}
