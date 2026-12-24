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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import io.github.maijunsec.fathom.dfa.analyze.pointer.ProgramTables;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;
import io.github.maijunsec.fathom.dfa.context.ContextSensitiveAnalyzer;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * Shared state passed to every {@link Checker}. Carries:
 *
 * <ul>
 *   <li>the global TAC store (read-only for checkers);</li>
 *   <li>the cross-TU call graph;</li>
 *   <li>the global {@link FindingReporter};</li>
 *   <li>a kind registry for {@link #findKind(String) name → kind} lookups;</li>
 *   <li>the R29 {@link AnalysisConfig} (k-CFA settings);</li>
 *   <li>the R29 {@link ContextSensitiveAnalyzer} (lazily built by the engine
 *       inside {@code run()}; may be null before then).</li>
 * </ul>
 *
 * <p>The engine builds a single context, passes it to each checker's
 * {@link Checker#initEngine(CheckerContext)}, and exposes it through
 * {@link DfaFunctionState#context()} for per-function state.</p>
 */
public final class CheckerContext {

    private final GlobalTACStore store;
    private final GlobalCallGraph callGraph;
    private final FindingReporter reporter;
    private final AnalysisConfig analysisConfig;
    private final Map<String, FactKind> kinds = new HashMap<>();
    /** Lazily set by the engine once the call graph is built. */
    private ContextSensitiveAnalyzer contextAnalyzer;
    /**
     * R318: the program-wide tables - the scope keys, the points-to
     * sets, the heap model.
     *
     * <p>They are properties of the program, and the program is
     * analysed once per run: the tables are built once and shared by
     * every checker, instead of every checker building its own.</p>
     */
    private ProgramTables programTables;

    public CheckerContext(GlobalTACStore store,
                          GlobalCallGraph callGraph,
                          FindingReporter reporter) {
        this(store, callGraph, reporter, AnalysisConfig.DEFAULT);
    }

    public CheckerContext(GlobalTACStore store,
                          GlobalCallGraph callGraph,
                          FindingReporter reporter,
                          AnalysisConfig analysisConfig) {
        this.store = Objects.requireNonNull(store, "store");
        this.callGraph = Objects.requireNonNull(callGraph, "callGraph");
        this.reporter = Objects.requireNonNull(reporter, "reporter");
        this.analysisConfig = Objects.requireNonNull(analysisConfig, "analysisConfig");
    }

    public GlobalTACStore store()         { return store; }
    public GlobalCallGraph callGraph()    { return callGraph; }
    public FindingReporter reporter()     { return reporter; }
    public AnalysisConfig analysisConfig() { return analysisConfig; }

    /** R29: lazily set by the engine. */
    public ContextSensitiveAnalyzer contextAnalyzer() { return contextAnalyzer; }
    public void setContextAnalyzer(ContextSensitiveAnalyzer a) {
        this.contextAnalyzer = a;
    }

    /**
     * R318: the program-wide tables of this run.
     *
     * <p>One holder per context, and the context is one per run - so
     * the tables are built once and shared, and they cannot outlive
     * the run they belong to.</p>
     */
    public synchronized ProgramTables programTables() {
        if (programTables == null) {
            programTables = new ProgramTables(store);
        }
        return programTables;
    }

    /** Register a kind. Called by checkers in their constructor (via
     *  {@code declareKinds}) and by the engine during initialization. */
    public void registerKind(FactKind kind) {
        FactKind prev = kinds.put(kind.name(), kind);
        if (prev != null && prev != kind) {
            throw new IllegalStateException(
                    "duplicate fact kind name: " + kind.name()
                            + " (registered by both " + prev.owner()
                            + " and " + kind.owner() + ")");
        }
    }

    /** Look up a kind by name. Returns empty if not registered. */
    public Optional<FactKind> findKind(String name) {
        return Optional.ofNullable(kinds.get(name));
    }

    /** All registered kinds. Read-only snapshot. */
    public List<FactKind> allKinds() {
        return new ArrayList<>(kinds.values());
    }
}
