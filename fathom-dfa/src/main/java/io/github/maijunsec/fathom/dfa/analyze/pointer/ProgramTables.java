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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import io.github.maijunsec.fathom.dfa.analyze.dataflow.IndexBounds;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.tac.ir.TacFunction;

/**
 * R318: the program-wide tables, built once per run.
 *
 * <p>Three tables are properties of the <em>program</em>, not of the
 * function the analysis happens to be walking:</p>
 *
 * <ul>
 *   <li>the scope key of every file-scope variable
 *       ({@link GlobalVarScopes});</li>
 *   <li>the points-to sets ({@link PointsToEngine});</li>
 *   <li>the heap model over them ({@link HeapModel}).</li>
 *   <li>R320: the null facts about the file-scope variables
 *       ({@link GlobalNullFacts}).</li>
 *   <li>R428: the length of the string behind a file-scope pointer
 *       ({@link GlobalStringLengths}).</li>
 *   <li>R413: the functions the function pointers may hold
 *       ({@link FunctionPointerTargets}).</li>
 * </ul>
 *
 * <p>Each of them is expensive - the points-to analysis is eager and
 * walks the whole program - and each of them used to be built by every
 * checker that needed it: the scope table by six checkers, the points-to
 * analysis and the heap model by three.  The same program was analysed
 * three times over, and the three copies lived at the same time.</p>
 *
 * <p>Now there is one holder per run, and the checkers ask it for the
 * tables they need.  The holder is reached through the
 * {@link io.github.maijunsec.fathom.dfa.analyze.CheckerContext}, which the engine builds
 * once and hands to every checker - so the sharing needs no global
 * state and cannot outlive the run it belongs to.</p>
 *
 * <p>The accessors are synchronized: the per-function analysis may run
 * on several threads, and the table must be built <em>once</em> even
 * then.  The lock is held while the table is built, so a second thread
 * waits for the first one rather than building its own copy.</p>
 */
public final class ProgramTables {

    /**
     * How many points-to analyses this JVM built.
     *
     * <p>A diagnostic, and the number the deduplication is about: a
     * run that builds one table per run has a delta of one here,
     * whatever the number of checkers is.</p>
     */
    private static final AtomicInteger POINTS_TO_BUILDS = new AtomicInteger();

    private final GlobalTACStore store;

    private GlobalVarScopes scopes;
    private PointsToEngine pointsTo;
    private HeapModel heap;
    private GlobalCopies globalCopies;
    private GlobalNullFacts globalNullFacts;
    private GlobalSlotFacts globalSlotFacts;
    private GlobalStringLengths globalStringLengths;
    private FunctionPointerTargets functionPointerTargets;
    private final Map<TacFunction, IndexBounds> indexBounds = new HashMap<>();

    /**
     * The tables of one program.
     *
     * @param store the program's TAC store
     */
    public ProgramTables(GlobalTACStore store) {
        this.store = store;
    }

    /**
     * R338: the reader that answers "is this array index provably
     * inside the array?" for one function.
     *
     * <p>The reader is a property of the function, and the three
     * narrow out-of-bounds rules all ask it - so it is built once
     * here and shared, like the scope table and the points-to
     * analysis.</p>
     */
    public synchronized IndexBounds indexBounds(TacFunction fn) {
        if (fn == null) {
            return null;
        }
        return indexBounds.computeIfAbsent(fn, IndexBounds::forFunction);
    }

    /**
     * The scope key of every file-scope variable.
     */
    public synchronized GlobalVarScopes scopes() {
        if (scopes == null) {
            scopes = GlobalVarScopes.of(store);
        }
        return scopes;
    }

    /**
     * R421: the file-scope variables that are copies of another one.
     *
     * <p>The table needs the scope table, so it is built after it.</p>
     */
    public synchronized GlobalCopies globalCopies() {
        if (globalCopies == null) {
            globalCopies = GlobalCopies.of(store, scopes());
        }
        return globalCopies;
    }

    /**
     * R320: the null facts about the program's file-scope variables.
     *
     * <p>The table needs the scope table, so it is built after it.</p>
     */
    public synchronized GlobalNullFacts globalNullFacts() {
        if (globalNullFacts == null) {
            globalNullFacts = GlobalNullFacts.of(store, scopes(), globalCopies());
        }
        return globalNullFacts;
    }

    /**
     * R323: what the slot of each file-scope variable holds.
     *
     * <p>The table needs the scope table, so it is built after it.</p>
     */
    public synchronized GlobalSlotFacts globalSlotFacts() {
        if (globalSlotFacts == null) {
            globalSlotFacts = GlobalSlotFacts.of(store, scopes(), globalCopies());
        }
        return globalSlotFacts;
    }

    /**
     * R428: how long is the string behind a file-scope pointer?
     *
     * <p>The table needs the scope table - a file-scope variable is keyed
     * by its scope key - so it is built after it.  It is built on demand:
     * a program whose analysis never reaches a file-scope variable never
     * pays for it.</p>
     */
    public synchronized GlobalStringLengths globalStringLengths() {
        if (globalStringLengths == null) {
            globalStringLengths = GlobalStringLengths.of(store, scopes());
        }
        return globalStringLengths;
    }

    /**
     * R413: the functions the program's function pointers may hold.
     *
     * <p>The table needs the scope table - a file-scope pointer is keyed
     * by its scope key - so it is built after it.</p>
     */
    public synchronized FunctionPointerTargets functionPointerTargets() {
        if (functionPointerTargets == null) {
            functionPointerTargets = FunctionPointerTargets.of(store, scopes());
        }
        return functionPointerTargets;
    }

    /**
     * The points-to sets of the program.
     */
    public synchronized PointsToEngine pointsTo() {
        if (pointsTo == null) {
            pointsTo = new PointsToEngine(store);
            POINTS_TO_BUILDS.incrementAndGet();
        }
        return pointsTo;
    }

    /**
     * The heap model of the program.
     */
    public synchronized HeapModel heap() {
        if (heap == null) {
            heap = new HeapModel(pointsTo(), store);
        }
        return heap;
    }

    /**
     * How many points-to analyses this JVM built.
     */
    public static int pointsToBuilds() {
        return POINTS_TO_BUILDS.get();
    }
}
