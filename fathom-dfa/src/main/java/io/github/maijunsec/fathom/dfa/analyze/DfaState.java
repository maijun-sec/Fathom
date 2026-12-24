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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;

/**
 * DFA state for a single instruction: every IR node the analysis
 * visits gets an object that carries typed facts and a queue of
 * suspicious paths produced by checkers to be solved.
 *
 * <p>Most checkers call {@link #annotate(FactKind)} from {@code initState}
 * and {@code addSuspiciousPath} from {@code checkState}. The engine fires these
 * hooks in the order declared in {@link Checker}.</p>
 *
 * <p><b>R171b:</b> the two collection fields are thread-safe so the engine
 * can dispatch {@code initState / checkState / exitState / checkTerminator}
 * across a ForkJoinPool without CME. Pre-R171b the engine was strictly
 * single-threaded so plain {@link LinkedHashMap} / {@link ArrayList} were
 * fine; post-R171b, multiple checkers may write to the same {@code DfaState}
 * concurrently. We use {@code Collections.synchronizedMap/List/Set} (rather
 * than {@code ConcurrentHashMap}) so the insertion-order iteration guarantee
 * (used by the post-pass solver) is preserved.</p>
 */
public class DfaState {

    private final TacInstruction instruction;
    private final DfaFunctionState functionState;

    /** {@code kind -> set of annotations of that kind} (in insertion order). */
    private final Map<FactKind, Set<DataflowFact>> annotations =
            Collections.synchronizedMap(new LinkedHashMap<>());

    /** Suspicious paths produced by checkers on this instruction; the engine collects
     *  them and hands them to the solver after the instruction is fully walked. */
    private final List<SuspiciousPath> suspiciousPaths =
            Collections.synchronizedList(new ArrayList<>());

    public DfaState(TacInstruction instruction, DfaFunctionState functionState) {
        this.instruction = Objects.requireNonNull(instruction, "instruction");
        this.functionState = Objects.requireNonNull(functionState, "functionState");
    }

    public TacInstruction instruction()     { return instruction; }
    public DfaFunctionState functionState() { return functionState; }

    /** Attach a dataflow fact of {@code kind} to this state. */
    public void annotate(FactKind kind, long userData) {
        // R171b: inner Set must also be thread-safe because the engine may
        // call annotate() concurrently from multiple checkers. Use
        // synchronizedSet(LinkedHashSet) to keep insertion order.
        Set<DataflowFact> bucket = annotations.computeIfAbsent(kind,
                k -> Collections.synchronizedSet(new LinkedHashSet<>()));
        bucket.add(new DataflowFact(kind, instruction, userData));
    }

    public void annotate(FactKind kind) {
        annotate(kind, 0L);
    }

    /** Whether at least one annotation of {@code kind} is present. */
    public boolean hasAnnotation(FactKind kind) {
        Set<DataflowFact> s = annotations.get(kind);
        return s != null && !s.isEmpty();
    }

    /** Get every annotation of {@code kind}. */
    public Set<DataflowFact> getAnnotations(FactKind kind) {
        Set<DataflowFact> s = annotations.get(kind);
        return s == null ? Set.of() : Set.copyOf(s);
    }

    /** Every kind that has at least one annotation. */
    public Set<FactKind> annotatedKinds() {
        return annotations.keySet();
    }

    /** Add a suspicious-path query. The engine collects these and hands them to
     *  the solver after the current instruction finishes. */
    public void addSuspiciousPath(SuspiciousPath path) {
        suspiciousPaths.add(Objects.requireNonNull(path, "path"));
        functionState.addSuspiciousPath(path);
    }

    /** Read-only view of the paths produced at this instruction. */
    public List<SuspiciousPath> suspiciousPaths() {
        return List.copyOf(suspiciousPaths);
    }
}
