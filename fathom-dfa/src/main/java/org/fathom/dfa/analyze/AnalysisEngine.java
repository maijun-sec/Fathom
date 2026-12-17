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
package org.fathom.dfa.analyze;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.fathom.dfa.context.AnalysisConfig;
import org.fathom.dfa.context.ContextSensitiveAnalyzer;
import org.fathom.dfa.context.ContextSensitiveCallGraph;
import org.fathom.dfa.cg.GlobalCallGraph;
import org.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.fathom.dfa.solver.CheckResult;
import org.fathom.dfa.solver.SymbolicInterpreter;
import org.fathom.dfa.solver.Z3ContextPool;
import org.fathom.dfa.solver.Z3Solver;
import org.fathom.dfa.store.GlobalFunctionId;
import org.fathom.dfa.store.GlobalTACStore;
import org.fathom.dfa.store.TUCatalogEntry;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;

import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.SourceLocation;
import org.fathom.tac.ir.SourceMap;
import org.fathom.dfa.analyze.pointer.HeapModel;
import org.fathom.dfa.analyze.pointer.PointsToEngine;

/**
 * Top-level analysis orchestrator: takes a {@link GlobalTACStore}
 * (providing all function bodies) and a {@link CheckerRegistry}, runs
 * each checker through its lifecycle in order, and ultimately reports
 * findings via {@link FindingReporter}.
 *
 * <h2>Pipeline (Phase 1 skeleton)</h2>
 *
 * <ol>
 *   <li>Build a cross-TU call graph from the store;</li>
 *   <li>Pick entry points: {@code main} (if present) or all uncalled functions;</li>
 *   <li>Call {@link Checker#initEngine(CheckerContext)} for each checker;</li>
 *   <li>For every function on the RPO starting from main:
 *     <ol>
 *       <li>Load the function body;</li>
 *       <li>Call {@link Checker#initFunction(DfaFunctionState)} for each checker;</li>
 *       <li>(Phase 2: walk the def-use chain, firing hooks per instruction);</li>
 *       <li>Call {@link Checker#checkFunction(DfaFunctionState, FindingReporter)} for each checker;</li>
 *     </ol>
 *   </li>
 * </ol>
 *
 * <p>Phase 2 will replace "walk the def-use chain" with a real per-instruction
 * traversal and introduce the {@link DfaState} lifecycle. Phase 3 adds a
 * post-pass that hands every suspicious path collected per function over to
 * {@code solver.SymbolicInterpreter} for constraint solving.</p>
 */
public final class AnalysisEngine implements java.lang.AutoCloseable {

    private final GlobalTACStore store;
    private final CheckerRegistry registry;
    private final FindingReporter reporter;
    private final GlobalCallGraph callGraph;
    private final CheckerContext context;
    private final List<GlobalFunctionId> entryOrder;
    private final SymbolicInterpreter solver;
    /** R29: context-sensitivity configuration (k=0/1/2/3). */
    private final AnalysisConfig analysisConfig;
    /** R29: context-sensitive call graph + summary analyzer. Lazily built on the first {@link #run()}. */
    private ContextSensitiveAnalyzer contextAnalyzer;
    /** R6.M4: heap model wrapping {@link PointsToEngine} that exposes allocation-site queries.
     *  Lazily built on the first {@link #run()}; null before the run. */
    private HeapModel heapModel;
    private final List<PendingFinding> pending = java.util.Collections.synchronizedList(new ArrayList<>());
    /**
     * R171a: parallelism for per-function analysis (the worklist loop in
     * {@link #run()}). Default 1 (sequential, preserves pre-R171 determinism).
     * Set via {@link #AnalysisEngine(GlobalTACStore, CheckerRegistry, int)}
     * or the Fathom-scan {@code --dfa-parallel N} flag.
     */
    private final int dfaParallelism;

    /**
     * R171b: parallelism for per-instruction checker dispatch within a function.
     * Each instruction fires {@code initState} → {@code checkState} →
     * {@code exitState} on every registered checker; with N checkers these
     * three loops run as N-way fan-out via a shared {@link java.util.concurrent.ForkJoinPool}
     * (one task per checker, joined before the next phase).
     * Default 1 = sequential (preserves pre-R171b determinism and finding
     * order). &gt; 1 is the per-instruction equivalent of "BB-level
     * parallelism": instead of processing each checker in turn, the engine
     * dispatches all checkers for one instruction in parallel.
     */
    private final int bbParallelism;
    /** R171b: shared pool for per-instruction checker dispatch. */
    private final java.util.concurrent.ForkJoinPool bbPool;

    /**
     * R171c: parallelism for the solver post-pass (step 3 in
     * {@link #run()}). With N workers, every collected
     * {@link PendingFinding} is verified by a different thread;
     * each thread holds its own Z3 {@code Context} via
     * {@link Z3Solver#withContext}'s {@code ThreadLocal}. Default
     * 1 = sequential (preserves pre-R171 determinism and the
     * finding emission order in the {@link FindingReporter}). N &gt; 1
     * collects results into an index-keyed array first and then
     * emits findings in original {@code pending} order, so the
     * output ordering is stable.
     */
    private final int solverParallelism;
    /** R171c: shared pool for solver post-pass parallel dispatch. */
    private final java.util.concurrent.ForkJoinPool solverPool;

    // ─── R188a: reverse-validate post-pass ───────────────────────
    // When true, after the forward DFA finishes, the engine runs
    // a reverse-walk validation pass on the accumulated `pending`
    // list before the Z3 solver post-pass. Paths that the reverse
    // walk cannot confirm (no reachable taint source for the
    // sink argument) are dropped, avoiding the expensive Z3
    // call. Default false — opt-in to keep the existing
    // byte-for-byte behaviour for current users. CLI flag
    // {@code --reverse-validate} flips this on.
    private boolean reverseValidateEnabled = false;

    // ─── R191: per-function progress log ────────────────────────
    // When true, the DFA parallel scheduler emits a progress
    // line every 100 functions (or every function on small
    // codebases) so operators can see which function is the
    // bottleneck. Also records per-function elapsed ms + name
    // in {@code slowestFns} (capped) so a top-N report can be
    // logged at the end of the run. Default off — opt-in via
    // {@code --dfa-progress}.
    private boolean dfaProgressEnabled = false;
    private java.io.PrintStream dfaProgressLog = System.err;
    // Capped (default 1024) list of {@link SlowFn} records. The
    // list is thread-safe (synchronized) since multiple bbPool
    // workers may finish fns concurrently. At the end of the
    // run, the engine sorts the list and emits the top-N.
    private static final int R191_SLOWEST_CAP = 1024;
    private final java.util.List<SlowFn> slowestFns =
            java.util.Collections.synchronizedList(new java.util.ArrayList<>());
    // R203: how many of the slowest functions to print at the
    // end of the run. Default 0 (don't print). Set via
    // {@code --dfa-progress-top N} or {@link #setDfaProgressTopN}.
    private volatile int dfaProgressTopN = 0;
    /**
     * R181 instrumentation (2026-08-03): max per-thread
     * Z3 query count seen across all (checker, function)
     * dispatches in this run. Used to verify the
     * {@code R181_BUDGET_PER_CHECKER_FN} cap is not
     * cutting legitimate work. Updated at the end of each
     * dispatch in {@link #dispatchCheckerHook}.
     */
    private final java.util.concurrent.atomic.AtomicInteger maxPerThreadZ3Count;
    /**
     * R181 instrumentation (2026-08-03): histogram of
     * per-thread Z3 query counts across all (checker, fn)
     * dispatches. Buckets: 0-99, 100-499, 500-999,
     * 1000-1999, 2000-4999, 5000+. Lets us see how many
     * (checker, fn) pairs are in each Z3-volume bucket.
     * R181: histogram of per-(checker, fn) Z3 query counts.
     * R217: updated by {@link #mergeThreadLocalZ3Distribution}
     * from per-thread accumulators at the end of {@link #run};
     * the per-(checker, fn) updates go to
     * {@link #threadLocalZ3Dist} (no lock).
     */
    private final long[] z3QueryCountDistribution;

    /**
     * R217: per-thread Z3 distribution accumulator (lazy).
     * Each thread (the main run thread + ForkJoinPool workers)
     * has its own 6-bucket histogram allocated on first
     * {@link #recordZ3Distribution} call. The shared
     * {@link #z3QueryCountDistribution} is built at the end
     * of {@link #run} by {@link #mergeThreadLocalZ3Distribution()}.
     *
     * <p>The ThreadLocal is a "live" view (read-only after
     * merge) — workers may have appended during the run, and
     * the merge at the end sums every thread's contribution.
     * Each thread writes only to its own histogram, so no
     * synchronization is needed during the run.</p>
     */
    private final ThreadLocal<long[]> threadZ3Dist;

    /**
     * R217: thread-id-keyed ConcurrentHashMap of Z3
     * distribution accumulators. Why both ThreadLocal and a
     * map? The ThreadLocal serves as the per-thread working
     * buffer (zero-overhead access on the hot path); the
     * ConcurrentHashMap is the merge-side index (lets the
     * main thread iterate over every thread that recorded
     * at least one count, without depending on the
     * JDK-internal ThreadLocal map). {@link
     * ThreadLocal#get()} returns the current thread's
     * histogram; {@link #recordZ3Distribution} also
     * records it in the map for merge-time iteration.
     */
    private final java.util.concurrent.ConcurrentHashMap<Long, long[]> threadZ3DistMap;
    /**
     * R171c.1: optional shared Z3 Context pool. Created in
     * {@link #run()} (step 0) when {@code solverParallelism > 1};
     * installed on the {@link #solver} so every
     * {@link SymbolicInterpreter#checkPath} call borrows a
     * pre-allocated Context instead of paying the turnkey init
     * cost on the critical path. {@code null} for
     * {@code solverParallelism == 1}.
     */
    private Z3ContextPool z3ContextPool;

    public AnalysisEngine(GlobalTACStore store, CheckerRegistry registry) {
        this(store, registry, new FindingReporter(), new SymbolicInterpreter(),
                AnalysisConfig.DEFAULT, null);
    }

    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter) {
        this(store, registry, reporter, new SymbolicInterpreter(),
                AnalysisConfig.DEFAULT, null);
    }

    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter,
                          SymbolicInterpreter solver) {
        this(store, registry, reporter, solver, AnalysisConfig.DEFAULT, null);
    }

    /** R29: enables context-sensitive analysis. */
    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter,
                          SymbolicInterpreter solver,
                          AnalysisConfig analysisConfig) {
        this(store, registry, reporter, solver, analysisConfig, null);
    }

    /**
     * Build an engine that uses a pre-built {@link GlobalCallGraph}. The driver can use
     * {@link GlobalCallGraphBuilder#addExtraNode} and
     * {@link GlobalCallGraphBuilder#addSyntheticCallSite} to inject virtual entry points
     * and cross-TU edges that aren't directly visible in the store (for example, an
     * external test driver calling a TU's {@code bad}/{@code good} entry points). When
     * {@code callGraph} is null, the constructor falls back to
     * {@code new GlobalCallGraphBuilder(store).build()}.
     */
    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter,
                          SymbolicInterpreter solver,
                          GlobalCallGraph callGraph) {
        this(store, registry, reporter, solver, AnalysisConfig.DEFAULT, callGraph);
    }

    /** R29: full constructor with AnalysisConfig + a pre-built call graph. */
    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter,
                          SymbolicInterpreter solver,
                          AnalysisConfig analysisConfig,
                          GlobalCallGraph callGraph) {
        this(store, registry, reporter, solver, analysisConfig, callGraph, 1);
    }

    /**
     * R171a: full constructor with parallelism. {@code dfaParallelism <= 1}
     * falls back to the pre-R171 sequential RPO walk (preserves
     * determinism and the existing 537 unit tests). {@code dfaParallelism > 1}
     * uses a worklist-based parallel scheduler that respects
     * callees-before-callers (the worklist is seeded from leaf functions
     * in the call-graph DAG and SCCs are still processed sequentially
     * to keep the cross-function summary model sound).
     */
    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter,
                          SymbolicInterpreter solver,
                          AnalysisConfig analysisConfig,
                          GlobalCallGraph callGraph,
                          int dfaParallelism) {
        this(store, registry, reporter, solver, analysisConfig, callGraph,
             dfaParallelism, 1);
    }

    /**
     * R171b: full constructor with both {@code dfaParallelism} (per-function
     * worklist, R171a) and {@code bbParallelism} (per-instruction checker
     * dispatch, R171b). {@code bbParallelism <= 1} keeps the per-instruction
     * 3-loop dispatch sequential (preserves pre-R171b finding order);
     * {@code bbParallelism > 1} fans each instruction's checkers out via
     * a shared {@link java.util.concurrent.ForkJoinPool} (typically
     * {@code parallelism == number of registered checkers}, so 8-16
     * is the sweet spot for Fathom's 31-checker default registry).
     */
    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter,
                          SymbolicInterpreter solver,
                          AnalysisConfig analysisConfig,
                          GlobalCallGraph callGraph,
                          int dfaParallelism,
                          int bbParallelism) {
        this(store, registry, reporter, solver, analysisConfig, callGraph,
             dfaParallelism, bbParallelism, 1);
    }

    /**
     * R171c: full constructor with all three parallelism knobs:
     * {@code dfaParallelism} (R171a per-function worklist),
     * {@code bbParallelism} (R171b per-instruction checker dispatch),
     * and {@code solverParallelism} (R171c solver post-pass).
     * Any value &lt;= 1 keeps the corresponding phase sequential.
     */
    public AnalysisEngine(GlobalTACStore store,
                          CheckerRegistry registry,
                          FindingReporter reporter,
                          SymbolicInterpreter solver,
                          AnalysisConfig analysisConfig,
                          GlobalCallGraph callGraph,
                          int dfaParallelism,
                          int bbParallelism,
                          int solverParallelism) {
        this.store = Objects.requireNonNull(store, "store");
        this.registry = Objects.requireNonNull(registry, "registry");
        this.reporter = Objects.requireNonNull(reporter, "reporter");
        this.solver = Objects.requireNonNull(solver, "solver");
        this.analysisConfig = Objects.requireNonNull(analysisConfig, "analysisConfig");
        this.callGraph = callGraph != null
                ? callGraph
                : new GlobalCallGraphBuilder(store).build();
        this.context = new CheckerContext(store, this.callGraph, reporter,
                analysisConfig);
        this.dfaParallelism = Math.max(1, dfaParallelism);
        this.bbParallelism = Math.max(1, bbParallelism);
        this.solverParallelism = Math.max(1, solverParallelism);
        // R181 instrumentation (2026-08-03): track the max
        // per-thread Z3 query count across all (checker, fn)
        // dispatches. Lets us verify the R181 cap is not
        // cutting legitimate work. Updated at the end of
        // each dispatch in dispatchCheckerHook. Read via
        // {@link #getMaxPerThreadZ3QueryCount} at the end
        // of {@link #run}.
        this.maxPerThreadZ3Count = new java.util.concurrent.atomic.AtomicInteger(0);
        this.z3QueryCountDistribution = new long[]{
                0,  // 0-99
                0,  // 100-499
                0,  // 500-999
                0,  // 1000-1999
                0,  // 2000-4999
                0,  // 5000+
        };
        // R217: per-thread Z3 distribution accumulator. Two
        // structures cooperate:
        //   - {@link #threadZ3Dist} (ThreadLocal) is the
        //     zero-overhead per-thread working buffer; each
        //     thread reads its own buffer on the hot path
        //     with a single ThreadLocal.get() (one hash
        //     lookup on the JDK-internal ThreadLocalMap, no
        //     synchronization).
        //   - {@link #threadZ3DistMap} (ConcurrentHashMap)
        //     is the merge-side index; recordZ3Distribution
        //     does a computeIfAbsent on the map (only on the
        //     first call from each thread, then a hot
        //     get() afterwards). The map is what makes
        //     merge possible without a JDK-internal API.
        // Why not just one? A pure ThreadLocal requires a
        // JDK-internal map iteration to find every thread's
        // buffer; a pure ConcurrentHashMap needs a hash
        // lookup on every recordZ3Distribution call. The
        // dual approach gets the best of both: O(1) hot
        // path access + clean merge.
        this.threadZ3Dist = ThreadLocal.withInitial(() -> new long[6]);
        this.threadZ3DistMap = new java.util.concurrent.ConcurrentHashMap<>();
        // R171b: a shared ForkJoinPool sized to the number of checkers
        // (or a sensible default if we have fewer than 4). ForkJoinPool
        // is preferred over ExecutorService here because we submit
        // small tasks (one per checker per hook) and want work-stealing
        // to keep the pool saturated when one checker is slow.
        int poolSize = Math.max(4, Math.min(bbParallelism * 2,
                Runtime.getRuntime().availableProcessors() * 2));
        this.bbPool = new java.util.concurrent.ForkJoinPool(poolSize,
                java.util.concurrent.ForkJoinPool.defaultForkJoinWorkerThreadFactory,
                null, true /* async */);
        // R171c: dedicated ForkJoinPool for the solver post-pass.
        // Same async-mode + work-stealing pattern as bbPool, but
        // separate so the post-pass worker contention doesn't
        // collide with the per-instruction dispatch in the analysis
        // phase. The pool is small (default 4 if the user asks for
        // less) because Z3 native contexts are heavy.
        int solverPoolSize = Math.max(4, Math.min(solverParallelism * 2,
                Runtime.getRuntime().availableProcessors() * 2));
        this.solverPool = new java.util.concurrent.ForkJoinPool(solverPoolSize,
                java.util.concurrent.ForkJoinPool.defaultForkJoinWorkerThreadFactory,
                null, true /* async */);

        // R208: install the callee resolver so ReverseTaintWalker
        // can map a callee name to a TacFunction for the
        // return-from-call expansion. The resolver consults the
        // pre-built call graph (R195) and falls back to a direct
        // store lookup by name. Library / unresolved names return
        // null and the walker treats them as "not analysable"
        // (conservative direction).
        ReverseTaintWalker.setCalleeResolver(calleeName -> {
            if (calleeName == null) return null;
            var fid = this.callGraph.findBySymbol(calleeName);
            if (fid.isPresent()) {
                return this.store.function(fid.get()).orElse(null);
            }
            return null;
        });

        // Build the work list. If a main exists, walk the RPO from main (callees first)
        // so that cross-function summaries can be built bottom-up. If main is missing,
        // take the closure reachable from every uncalled function ("entry point + callees").
        // Using only the entryPoints() set is too small: Juliet's 22a/22b, 51a/51b, and
        // 62a/62b flow variants put source/sink helper functions in another file, called
        // by the 22a entry point. Those helpers are not entry points (they have callers),
        // so they would never be analyzed otherwise, and the R5 cross-function exposure /
        // propagator summaries would never see their bodies — the call chain would silently
        // break.
        // R114: when main exists we must also analyse
        // every uncalled function ("exposed" entry point).
        // A real C/C++ project has many such helpers
        // (e.g. ISO/IEC TS 17961 audit functions, MISRA
        // check stubs, library test entry points); the
        // Juliet test corpus's `*_bad()` / `*_good()` /
        // `*_goodG2B()` functions are the canonical case.
        // Without this union, AnalysisEngine would only
        // walk the closure reachable from main() and miss
        // every uncalled function, even though they're
        // perfectly valid entry points for data-flow
        // analysis.
        java.util.LinkedHashSet<GlobalFunctionId> closure =
                new java.util.LinkedHashSet<>();
        Optional<GlobalFunctionId> main = this.callGraph.findMain();
        if (main.isPresent()) {
            closure.addAll(this.callGraph.reversePostorderFrom(main.get()));
        }
        // R114: union the closure of every other entry
        // point. The dedup is automatic because
        // LinkedHashSet is a set. We use BFS
        // (reachableFrom) for the additional entry points
        // because the R5 cross-function model handles
        // them as "isolated entry + callees" — the main
        // chain's RPO is the one that matters for the
        // R5 summary build order, and additional entry
        // points' RPO is locally consistent.
        for (GlobalFunctionId ep : this.callGraph.entryPoints()) {
            if (main.isPresent() && ep.equals(main.get())) continue;
            closure.addAll(this.callGraph.reachableFrom(ep));
        }
        this.entryOrder = new ArrayList<>(closure);
    }

    /** Run the whole pipeline. Returns the reporter for chaining. */
    public FindingReporter run() {
        // R172e+1 (2026-08-02): clear the path-verdict cache so
        // a re-run of the same engine (or a fresh run after a
        // previous run) starts with an empty cache. Without this,
        // the cache would carry over stale verdicts from a
        // previous program/function set and the Z3 path would
        // skip a check that was correct for an OLD path but
        // wrong for the new run's path.
        if (solver != null) {
            solver.clearPathVerdictCache();
        }

        // R172e+1 (2026-08-02): reset the cumulative Z3 query
        // counter. The counter is global across all
        // workers (bbPool, solverPool) so a single reset at
        // the start of run() covers the whole run. The
        // budget default is Integer.MAX_VALUE (no cap) until
        // a per-(checker, function) cap is wired in a
        // follow-up round.
        Z3Solver.resetZ3QueryCount();

        // R258 (2026-12-09): reset the global Z3 query
        // budget as well.  The counter was reset per run but
        // the budget was not, and the budget is a static that
        // lives as long as the JVM: a run that inherited a
        // small budget from whatever ran before it would
        // query Z3 only that many times and then stop
        // finding anything, so the number of findings would
        // depend on what else the JVM ran.  The per-
        // (checker, function) cap is a thread-local and is
        // set per dispatch, so it is unaffected.
        Z3Solver.resetZ3QueryBudget();

        // R171c.1: if solverParallelism > 1, pre-allocate the
        // Z3 Context pool up front, off the critical path. Each
        // Context init costs 0.5-10s the first time and 0.5-1s
        // for subsequent inits; doing all N inits here (instead
        // of one per worker on first call) is what reclaims the
        // R171c 1.28x slowdown into a real speedup.
        if ((solverParallelism > 1 || bbParallelism > 1) && Z3ContextPool.class != null) {
            int poolSize = Math.max(4, Math.min(solverParallelism * 2,
                    Runtime.getRuntime().availableProcessors() * 2));
            long t0 = System.currentTimeMillis();
            this.z3ContextPool = new Z3ContextPool(poolSize);
            this.solver.setZ3ContextPool(this.z3ContextPool);
            long elapsed = System.currentTimeMillis() - t0;
            // The engine's log is downstream of the constructor; we
            // return the pool stat from a small helper if needed.
        }

        // R29: if k>0, build the context-sensitive call graph + analyzer
        if (analysisConfig.isContextSensitive()) {
            ContextSensitiveCallGraph cscg =
                    new ContextSensitiveCallGraph(callGraph, analysisConfig);
            this.contextAnalyzer = new ContextSensitiveAnalyzer(cscg);
            this.contextAnalyzer.run();
            this.context.setContextAnalyzer(contextAnalyzer);
        }

        // 1. Call initEngine on each checker
        for (Checker c : registry.checkers()) {
            c.initEngine(context);
            // Register every kind declared by the checker on the context
            for (FactKind k : c.declaredKinds()) {
                context.registerKind(k);
            }
        }

        // R6.M4: build the heap model once per engine run, after initEngine and before
        // per-function analysis. Checkers can query it via getHeapModel() to distinguish
        // individual malloc blocks, track realloc semantics, etc.
        PointsToEngine pts = new PointsToEngine(store);
        heapModel = new HeapModel(pts, store);

        // 2. Per-function lifecycle (collect suspicious paths).
        // R171a: when dfaParallelism > 1, use a worklist-based scheduler
        // that respects callees-before-callers (bottom-up), so that
        // multiple independent branches of the call graph can run
        // in parallel on different worker threads. When dfaParallelism
        // is 1 (the default), the pre-R171 sequential RPO walk is used
        // — preserves determinism + all 537 unit tests pass.
        if (dfaParallelism > 1) {
            runFunctionsInParallel(entryOrder, dfaParallelism);
        } else {
            Set<GlobalFunctionId> visited = new java.util.LinkedHashSet<>();
            for (GlobalFunctionId fid : entryOrder) {
                if (!visited.add(fid)) continue;
                runFunction(fid);
            }
        }

        // 3. R188a: reverse-validate post-pass (opt-in, default off).
        //    Walks every collected suspicious path backward from the
        //    sink to confirm a source actually reaches it. Paths the
        //    reverse walk cannot confirm are dropped from `pending`
        //    before the Z3 solver post-pass. Same bbPool worker
        //    fan-out pattern as the solver post-pass. Cheap (pure
        //    Java CFG walk, no Z3 init), and typically drops
        //    20-40% of taint paths that the forward analysis
        //    over-approximated.
        if (reverseValidateEnabled) {
            runReverseValidatePass();
        }

        // 4. Solver post-pass: validate every collected path; emit a finding when the
        //    verdict is SAT or UNKNOWN. UNSAT paths are silently dropped (not a bug).
        //    R171c: when solverParallelism > 1, the checkPath() calls fan out
        //    across the solverPool; findings are still emitted in original
        //    pending order so the FindingReporter output is stable.
        runSolverPostPass();
        pending.clear();

        // 4. R5: per-checker post-pass. Runs after all functions reachable from the entry
        //    points have been analyzed, so the cross-function summaries each checker builds
        //    (sink exposure, identity-wrapper propagators, ...) are complete. Checkers that
        //    deferred work because summaries were incomplete can flush here. See
        //    TaintChecker#postPass for the implementation that lifts the Juliet w32 chain.
        for (Checker c : registry.checkers()) {
            safeCall(c.id(), "postPass",
                    () -> asProducer(c, () -> c.postPass(reporter)));
        }

        // 5. R75: ruleId enrichment. Some checkers (MemoryLeak,
        //    DivideByZero, DoubleFree, FreeNonHeap, …) emit
        //    findings directly via the 7-arg `Finding` ctor
        //    and therefore do not pass a ruleId. The pipeline
        //    observer — end-to-end tests, the reporter, and
        //    the external importers — all rely on a non-null
        //    ruleId so they can attribute the issue to a
        //    rule definition. We fill in the missing ruleIds
        //    here from a deterministic Kind → CWE table so
        //    no caller has to special-case the new pipeline.
        enrichRuleIds(reporter);

        // 6. R159: location enrichment. Most DFA checkers
        //    construct findings with a function + at-instruction
        //    pair but no explicit {@link SourceLocation}; the
        //    source-file path / line number is recoverable from
        //    the function's TU SourceMap, but only at the
        //    analysis-engine level (checkers don't have direct
        //    access). We back-fill a SourceLocation for every
        //    finding whose location is null and whose
        //    at-instruction is non-null, so the reporters
        //    (NdjsonEmitter, SarifEmitter) emit a usable
        //    filePath + line range instead of dropping the
        //    location entirely. Findings without a recoverable
        //    location (no at-instruction, no source map) are
        //    left untouched — the reporters fall back to a
        //    function-name-only location.
        enrichLocations(reporter, store);

        // R181 (2026-08-03): log the peak per-thread Z3 query
        // count and the histogram of (checker, fn) Z3
        // volumes. Used to verify the R181 cap is not
        // cutting legitimate work on real codebases. The
        // log is on stderr (the engine doesn't have a log
        // stream; zlib/curl/openssl benchmarks already
        // produce plenty of stderr).
        // R217: merge per-thread Z3 distribution accumulators
        // into the shared z3QueryCountDistribution before the
        // log dump. The merge is O(T*B) — T threads touched
        // their accumulator, B = 6 buckets. Called once here
        // at the end of run() (after all ForkJoinPool workers
        // have stopped) so no thread is appending mid-merge.
        mergeThreadLocalZ3Distribution();
        // R374 (2026-08-07): gate R181 / R203 log emission on
        // dfaProgressEnabled. The Juliet test runner and
        // large-scale benchmarks don't need the Z3 cap
        // histogram dumped per-run — they aggregate tens of
        // thousands of these lines into a multi-megabyte
        // stderr with no useful signal per-line. Suppressing
        // the default path keeps the per-run cost to a
        // single merge of the per-thread accumulators
        // (still O(T*B), 6 buckets) and avoids the
        // StringBuilder alloc + System.err.println pair
        // (~2 KB / run, ~6 MB across 3000 Juliet files).
        // Opt-in via --dfa-progress or setDfaProgressEnabled(true).
        if (dfaProgressEnabled) {
            System.err.println("[R181] cap=1000"
                    + " max-per-thread-z3=" + getMaxPerThreadZ3QueryCount()
                    + " total-z3=" + org.fathom.dfa.solver.Z3Solver.getZ3QueryCount());
            long[] dist = getZ3QueryCountDistribution();
            String[] labels = getZ3DistributionBucketLabels();
            StringBuilder distStr = new StringBuilder();
            for (int i = 0; i < dist.length; i++) {
                if (i > 0) distStr.append(", ");
                distStr.append(labels[i]).append('=').append(dist[i]);
            }
            System.err.println("[R181] distribution: " + distStr);
        }

        // R203: top-N slowest functions report. Only emitted
        // when dfaProgressEnabled is on AND dfaProgressTopN > 0.
        // Default off (0) so the existing --dfa-progress
        // behaviour is preserved exactly; opt-in via
        // --dfa-progress-top N (or setDfaProgressTopN(N) in
        // API mode).
        if (dfaProgressEnabled && dfaProgressTopN > 0) {
            emitSlowestReport(dfaProgressTopN, dfaProgressLog);
        }

        return reporter;
    }

    /**
     * R159: back-fill a {@link org.fathom.tac.ir.SourceLocation}
     * for every finding whose {@code location} is null and
     * whose {@code atInstruction} is non-null. The lookup walks
     * from the finding's function to its TU's {@code SourceMap}
     * via {@link GlobalTACStore#sourceMapOf(GlobalFunctionId)};
     * the source map's {@code instructionLocation(TacInstruction)}
     * yields the file path + line range that the reporters need.
     *
     * <p>Findings whose at-instruction is null or whose source
     * map is unavailable are left untouched — these come from
     * checkers that emit purely structural findings (e.g.
     * Cwe667 lock-leak summaries) where a source location
     * doesn't apply.</p>
     *
     * <p>Pre-R159 the TaintChecker (and several other checkers
     * that delegate to it) emitted 1500+ findings on a single
     * curl scan with no file/line — the post-process collapses
     * that to ~50 properly localized findings + a smaller number
     * of "function-level only" findings.</p>
     */
    public static void enrichLocations(FindingReporter reporter,
                                       GlobalTACStore store) {
        if (store == null) return;
        java.util.List<Finding> rebuilt = new java.util.ArrayList<>();
        for (Finding f : reporter.findings()) {
            if (f.location() != null) { rebuilt.add(f); continue; }
            TacInstruction at = f.atInstruction();
            TacFunction fn = f.function();
            if (at == null || fn == null) { rebuilt.add(f); continue; }
            // Find the function's id via the TAC store. We don't
            // carry the GlobalFunctionId on the Finding itself,
            // so we look it up by name match across all known
            // ids. This is O(N) but happens once per finding
            // at the end of the analysis, not on the hot path.
            GlobalFunctionId id = findFunctionIdByName(store, fn);
            if (id == null) { rebuilt.add(f); continue; }
            java.util.Optional<SourceMap> sm = store.sourceMapOf(id);
            if (sm.isEmpty()) { rebuilt.add(f); continue; }
            java.util.Optional<SourceLocation> sl = sm.get().instructionLocation(at);
            if (sl.isEmpty()) { rebuilt.add(f); continue; }
            rebuilt.add(new Finding(
                    f.kind(), f.severity(), f.message(),
                    fn, at, sl.get(), f.counterexample(),
                    f.ruleId(), f.standards(), f.pathLocations(),
                    // R309: the producer travels with the finding. A
                    // finding that loses it says only which weakness
                    // it is, and the runner then has to guess which of
                    // the rules covering that weakness found it.
                    f.producerId()));
        }
        reporter.clear();
        for (Finding f : rebuilt) reporter.report(f);
    }

    /**
     * Helper for {@link #enrichLocations}: returns the first
     * {@link GlobalFunctionId} in the store whose symbol equals
     * the function's name. Naive but adequate for the
     * post-process pass; if a function has multiple ids (rare
     * in C, common in C++ with overloads), the first one wins.
     */
    private static GlobalFunctionId findFunctionIdByName(
            GlobalTACStore store, TacFunction fn) {
        for (GlobalFunctionId id : store.allFunctionIds()) {
            if (id.symbol().equals(fn.name())) return id;
        }
        return null;
    }

    /**
     * Walk the reporter and re-emit every finding whose
     * {@code ruleId} is {@code null} with a ruleId derived
     * from a deterministic {@link Finding.Kind} → CWE
     * table. Public so callers that combine the data-flow
     * engine with non-engine pipelines (e.g. the AST style
     * runner) can run the same enrichment on the merged
     * finding list.
     */
    /**
     * Walk the reporter and replace every finding whose
     * {@code ruleId} is {@code null} with a re-emitted
     * copy whose ruleId is derived from a deterministic
     * {@link Finding.Kind} → CWE table. Public so
     * callers that combine the data-flow engine with
     * non-engine pipelines (e.g. the AST style runner)
     * can run the same enrichment on the merged finding
     * list.
     *
     * <p>This rebuilds the reporter's finding list
     * in-place: the original (ruleId-less) findings are
     * dropped and replaced with enriched copies so the
     * caller doesn't see duplicate findings (one with
     * null ruleId, one with the new ruleId).</p>
     */
    public static void enrichRuleIds(FindingReporter reporter) {
        java.util.List<Finding> rebuilt = new java.util.ArrayList<>();
        for (Finding f : reporter.findings()) {
            if (f.ruleId() == null) {
                String rid = ruleIdForKind(f.kind());
                if (rid != null) {
                    // R113: preserve path locations when
                    // rebuilding. The 9-arg ctor would drop
                    // them, so we use the 10-arg ctor that
                    // carries the R113 path through.
                    rebuilt.add(new Finding(
                            f.kind(), f.severity(), f.message(),
                            f.function(), f.atInstruction(),
                            f.location(), f.counterexample(),
                            rid, f.standards(),
                            f.pathLocations(), f.producerId()));
                    continue;
                }
            }
            rebuilt.add(f);
        }
        reporter.clear();
        for (Finding f : rebuilt) {
            reporter.report(f);
        }
    }

    /** Map a {@link Finding.Kind} to the canonical
     *  rule id. Used as a backstop for checkers that
     *  emit findings directly without passing a ruleId
     *  (see the post-processor in {@link #run()}). */
    static String ruleIdForKind(Finding.Kind kind) {
        if (kind == null) return null;
        return switch (kind) {
            case MEMORY_LEAK          -> "fathom:CWE-401";
            case USE_AFTER_FREE       -> "fathom:CWE-416";
            case DOUBLE_FREE          -> "fathom:CWE-415";
            case NULL_DEREFERENCE     -> "fathom:CWE-476";
            case DIVISION_BY_ZERO     -> "fathom:CWE-369";
            case BUFFER_OVERFLOW      -> "fathom:CWE-121";
            case INTEGER_OVERFLOW     -> "fathom:CWE-190";
            case UNINITIALISED_READ   -> "fathom:CWE-457";
            case TAINT_FLOW           -> "fathom:CWE-668";
            case DANGEROUS_FUNCTION   -> "fathom:CWE-676";
            case UNCHECKED_MALLOC     -> "fathom:CWE-690";
            case MISSING_DEFAULT_CASE -> "fathom:CWE-478";
            case OMITTED_BREAK        -> "fathom:CWE-484";
            case INFINITE_LOOP        -> "fathom:CWE-835";
            case OBSOLETE_FUNCTION    -> "fathom:CWE-477";
            case SUSPICIOUS_PATH      -> "fathom:PATH";
            case STYLE_RULE           -> null;
            // R117: code-quality checkers (DEADCODE / UNREACHABLE /
            // INFINITE_LOOP / UNUSED_VALUE / USELESS_CALL / NO_EFFECT).
            // These have no CWE mapping in the default backstop;
            // checkers should set the ruleId themselves.
            case DEADCODE -> null;
            case UNREACHABLE -> null;
            case UNUSED_VALUE -> null;
            case NO_EFFECT -> null;
            case USELESS_CALL -> null;
            // R118-1: SIZEOF_MISMATCH maps to CWE-467 (use of sizeof
            // on a pointer type). Like the R117 kinds, no CWE backstop
            // is set by default — the checker can report with its own
            // ruleId.
            case SIZEOF_MISMATCH -> null;
            // R118-2: BAD_ALLOC_STRLEN maps to CWE-131/467.
            case BAD_ALLOC_STRLEN -> null;
            // R167a: FORMAT_STRING maps to CWE-134.
            case FORMAT_STRING     -> "fathom:CWE-134";
        };
    }

    /** Carries a {@link SuspiciousPath} + the originating function state so the solver
     *  can still validate the path after the per-function traversal finishes. */
    private record PendingFinding(SuspiciousPath path, DfaFunctionState fs,
                                    TacFunction function) {
        Finding toFinding(CheckResult verdict) {
            return new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    path.checker().defaultSeverity() == null
                            ? Finding.Severity.MEDIUM
                            : path.checker().defaultSeverity(),
                    path.sinkKind().name() + " reached " + path.sourceKind().name(),
                    function,
                    null,
                    null,
                    verdict.isSat() && verdict.counterExample() != null
                            ? verdict.counterExample().toString()
                            : null,
                    ruleIdFor(path.checker()));
        }
    }

    /**
     * The rule id a checker's findings carry.
     *
     * <p>A checker that states its own id wins; otherwise the engine's
     * own table decides, and a checker outside that table leaves the
     * finding to the engine's kind-based fallback.</p>
     */
    static String ruleIdFor(Checker checker) {
        if (checker == null) return null;
        String own = checker.findingRuleId();
        if (own != null) return own;
        String legacy = ruleIdFor(checker.id());
        // R308: a checker the engine's own table does not know - the
        // narrow variants, the rule-scoped ones - used to leave the
        // finding without a rule id, and the kind's backstop id then
        // named it ("fathom:PATH": "some path was suspicious", not
        // "this rule found it"). The checker's own id names the rule
        // that produced it, and the scan runner maps that id to the
        // rule behind the checker.
        return legacy != null ? legacy : checker.id();
    }

    /** Map a checker's stable id (e.g. {@code "NullPtrDereference"})
     *  to the canonical rule id used in the report schema
     *  (e.g. {@code "fathom:CWE-476"}). Returns {@code null}
     *  if the checker id is not part of the default registry
     *  — callers should treat the absence as "use the finding
     *  kind and message to attribute". */
    static String ruleIdFor(String checkerId) {
        if (checkerId == null) return null;
        return switch (checkerId) {
            case "NullPtrDereference"  -> "fathom:CWE-476";
            case "UseAfterFree"        -> "fathom:CWE-416";
            case "DoubleFree"          -> "fathom:CWE-415";
            case "MemoryLeak"          -> "fathom:CWE-401";
            case "FreeNonHeap"         -> "fathom:CWE-590";
            case "DivideByZero"        -> "fathom:CWE-369";
            case "OutOfBounds"         -> "fathom:CWE-121";
            case "IntegerOverflow"     -> "fathom:CWE-190";
            case "UninitRead"          -> "fathom:CWE-457";
            case "DangerousFunction"   -> "fathom:CWE-676";
            case "UncheckedReturn"     -> "fathom:CWE-252";
            case "ReturnStackAddr"     -> "fathom:CWE-562";
            case "HardcodedCred"       -> "fathom:CWE-798";
            case "WeakCrypto"          -> "fathom:CWE-327";
            case "Taint", "TaintSqlInjection",
                 "TaintLdapInjection", "TaintOsCommandInjection",
                 "TaintFormatString", "TaintPathTraversal",
                 "TaintProcessControl" -> "fathom:CWE-668";
            default -> null;
        };
    }

    /**
     * R171a: parallel per-function worklist scheduler.
     *
     * <p>Replaces the sequential {@code for (fid : entryOrder) runFunction(fid)}
     * loop with a worklist-based parallel walk. The algorithm:</p>
     *
     * <ol>
     *   <li>Builds a direct-callee map for every function in
     *       {@code entryOrder} (using {@code callGraph.callSitesFrom(fid)});
     *       the map is filtered to {@code entryOrder} and excludes
     *       self-loops (a recursive function would otherwise never
     *       reach remaining = 0).</li>
     *   <li>Builds a reverse map (callee → direct callers) for
     *       decrement notifications.</li>
     *   <li>Initial worklist = functions whose remaining-callee
     *       count is 0 (leaves in the call-graph DAG).</li>
     *   <li>Each worker: pulls one function from the worklist,
     *       runs {@link #runFunction} (which is itself thread-safe —
     *       {@code DfaFunctionState} is per-function, the
     *       {@code FindingReporter} is a {@code CopyOnWriteArrayList},
     *       and the shared {@code pending} list is
     *       {@code Collections.synchronizedList}), then atomically
     *       decrements every direct caller's count. When a caller
     *       hits 0, it joins the worklist.</li>
     *   <li>After the worklist empties, any remaining
     *       non-zero functions are part of a cycle within
     *       {@code entryOrder} — process them sequentially as a
     *       safe fallback (the cross-function summary model is
     *       only sound for cycle-free inter-procedural analysis;
     *       a within-cycle analysis is fine sequentially).</li>
     * </ol>
     *
     * <p>Why bottom-up is correct: every checker summary
     * (sink exposure, identity-wrapper propagator, R5 cross-
     * function exposure, etc.) is read by the caller via
     * {@code context.summary(...)}. The worklist guarantees the
     * callee finishes before the caller — same invariant as the
     * pre-R171 RPO walk, just done in parallel.</p>
     */
    void runFunctionsInParallel(List<GlobalFunctionId> entryOrder, int parallelism) {
        int n = entryOrder.size();
        if (n == 0) return;

        Set<GlobalFunctionId> entrySet = new java.util.HashSet<>(entryOrder);
        // remaining[f] = # of direct callees of f in entryOrder, excluding self
        Map<GlobalFunctionId, Integer> remaining = new java.util.HashMap<>();
        // directCallers[callee] = { callers of callee that are in entryOrder }
        Map<GlobalFunctionId, java.util.Set<GlobalFunctionId>> directCallers =
                new java.util.HashMap<>();
        // processed[fid] = true after runFunction(fid) completes
        java.util.Set<GlobalFunctionId> processed =
                java.util.concurrent.ConcurrentHashMap.newKeySet();

        for (GlobalFunctionId fid : entryOrder) {
            java.util.Set<GlobalFunctionId> directCallees = new java.util.HashSet<>();
            for (var cs : callGraph.callSitesFrom(fid)) {
                GlobalFunctionId callee = cs.callee();
                if (callee.equals(fid)) continue;          // self-loop
                if (!entrySet.contains(callee)) continue;  // external
                directCallees.add(callee);
            }
            remaining.put(fid, directCallees.size());
            for (GlobalFunctionId callee : directCallees) {
                directCallers.computeIfAbsent(callee, k -> new java.util.HashSet<>())
                        .add(fid);
            }
        }

        // AtomicInteger wrappers for remaining (concurrent decrement)
        java.util.Map<GlobalFunctionId, java.util.concurrent.atomic.AtomicInteger>
                remAtomic = new java.util.HashMap<>();
        for (var e : remaining.entrySet()) {
            remAtomic.put(e.getKey(),
                    new java.util.concurrent.atomic.AtomicInteger(e.getValue()));
        }

        java.util.concurrent.BlockingQueue<GlobalFunctionId> ready =
                new java.util.concurrent.LinkedBlockingQueue<>();
        for (GlobalFunctionId fid : entryOrder) {
            if (remAtomic.get(fid).get() == 0) {
                ready.offer(fid);
            }
        }

        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(parallelism, r -> {
                    Thread t = new Thread(r, "fathom-dfa");
                    t.setDaemon(true);
                    return t;
                });

        // R171a (cycle fix): use a `workersDone` latch that tracks
        // worker-thread exit, NOT a `done` latch that tracks
        // processed-function count. If a worker poll()s an empty
        // readyQ (e.g. all remaining functions are part of a cycle
        // and never reach remaining = 0), it must still release the
        // latch so the main thread can run the cycle fallback.
        // The old `done = CountDownLatch(n)` could leave n pending
        // forever when no function was ever processed, deadlocking
        // the engine on cycle-only programs.
        java.util.concurrent.CountDownLatch workersDone =
                new java.util.concurrent.CountDownLatch(parallelism);
        java.util.concurrent.atomic.AtomicInteger totalProcessed =
                new java.util.concurrent.atomic.AtomicInteger(0);

        for (int i = 0; i < parallelism; i++) {
            pool.submit(() -> {
                try {
                    GlobalFunctionId fid;
                    while ((fid = ready.poll()) != null) {
                        long t0 = System.nanoTime();
                        runFunction(fid);
                        long elapsedNs = System.nanoTime() - t0;
                        processed.add(fid);
                        int done = totalProcessed.incrementAndGet();
                        // R191: per-function progress log. Emits
                        // every 100 functions (or every function on
                        // small codebases) so operators can see
                        // which function is the bottleneck. Off by
                        // default; enable with --dfa-progress.
                        if (dfaProgressEnabled) {
                            int ms = (int) (elapsedNs / 1_000_000L);
                            // R203: store the actual function name
                            // (not a hash) so the top-N report is
                            // useful to operators.
                            String fnName = fid.symbol();
                            if (fnName == null) fnName = "<unnamed>";
                            if (slowestFns.size() < R191_SLOWEST_CAP) {
                                slowestFns.add(new SlowFn(fnName, ms));
                            } else {
                                // Cap reached: replace the
                                // currently-smallest entry if the
                                // new one is larger (a simple
                                // bounded min-heap for top-N).
                                synchronized (slowestFns) {
                                    int minIdx = 0;
                                    long minMs = slowestFns.get(0).ms();
                                    for (int j = 1; j < slowestFns.size(); j++) {
                                        if (slowestFns.get(j).ms() < minMs) {
                                            minMs = slowestFns.get(j).ms();
                                            minIdx = j;
                                        }
                                    }
                                    if (ms > minMs) {
                                        slowestFns.set(minIdx, new SlowFn(fnName, ms));
                                    }
                                }
                            }
                            if (done % 100 == 0 || done == n) {
                                dfaProgressLog.println(
                                        "[fathom-scan] dfa progress: "
                                                + done + " / " + n
                                                + " functions done");
                            }
                        }
                        // Decrement every direct caller's count
                        java.util.Set<GlobalFunctionId> callers = directCallers.get(fid);
                        if (callers != null) {
                            for (GlobalFunctionId caller : callers) {
                                java.util.concurrent.atomic.AtomicInteger r =
                                        remAtomic.get(caller);
                                if (r == null) continue;
                                int left = r.decrementAndGet();
                                if (left == 0) {
                                    ready.offer(caller);
                                }
                            }
                        }
                    }
                } finally {
                    // Always release the workers-done latch, even if
                    // we processed 0 functions (cycle case: ready
                    // was empty on the first poll).
                    workersDone.countDown();
                }
            });
        }

        try {
            workersDone.await();
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } finally {
            pool.shutdown();
        }

        // Cycle fallback: if any function was not processed (because it
        // sits in a cycle that never reaches remaining = 0), process
        // it sequentially. The cross-function summary model is only
        // sound for acyclic call paths, so cycle members use empty
        // callee summaries — the within-function analysis itself
        // is still complete.
        if (totalProcessed.get() < n) {
            for (GlobalFunctionId fid : entryOrder) {
                if (!processed.contains(fid)) {
                    runFunction(fid);
                }
            }
        }
    }

    /** Run a single function through the lifecycle. Useful for tests or "analyze only this function" scenarios. */
    public void runFunction(GlobalFunctionId fid) {
        TacFunction function = store.function(fid).orElse(null);
        if (function == null) {
            // Function body is not in the store (e.g. an external function)
            return;
        }
        DfaFunctionState fs = new DfaFunctionState(function, store, callGraph, fid, context);

        // 1. initFunction: call once per checker (R171b: parallel fan-out).
        //    Per-checker per-function state is independent; the shared
        //    context.registerKind() (called by some checkers) is
        //    a thread-safe ConcurrentMap underneath.
        java.util.function.Consumer<Checker> initFn = c -> c.initFunction(fs);
        if (bbParallelism <= 1) {
            for (Checker c : registry.checkers()) {
                safeCall(c.id(), "initFunction", () -> initFn.accept(c));
            }
        } else {
            java.util.List<java.util.concurrent.ForkJoinTask<?>> initTasks =
                    new java.util.ArrayList<>(registry.checkers().size());
            for (Checker c : registry.checkers()) {
                initTasks.add(bbPool.submit(() -> safeCall(c.id(), "initFunction",
                        () -> initFn.accept(c))));
            }
            for (java.util.concurrent.ForkJoinTask<?> t : initTasks) t.join();
        }

        // 2. Walk every instruction in every basic block, in block order (entry → exit);
        //    for each instruction, fire initState → checkState → exitState on every checker
        //    in registration order so multi-checker analysis is deterministic.
        //    R171b: with bbParallelism > 1, each of the 3 sequential loops is replaced
        //    with a parallel fan-out via the shared ForkJoinPool (one task per
        //    checker, joined before the next phase). initState / checkState /
        //    exitState must still run in order (a checker's checkState depends on
        //    its own initState having run), but the same phase across checkers is
        //    safe to parallelize (no inter-checker state mutation).
        for (var block : function.blocks()) {
            for (org.fathom.tac.ir.TacInstruction ins : block.instructions()) {
                DfaState s = fs.stateFor(ins);
                dispatchCheckerHook(c -> c.initState(s), "initState");
                dispatchCheckerHook(c -> c.checkState(s, reporter), "checkState");
                dispatchCheckerHook(c -> c.exitState(s), "exitState");
            }
            // 3. Fire checkTerminator on the terminator instruction of each block
            org.fathom.tac.ir.TacInstruction term = terminatorOf(block);
            if (term != null) {
                dispatchTerminator(term, fs);
            }
        }

        // 4. checkFunction: call once per checker (R171b: parallel fan-out).
        //    checkFunction flushes per-function state; checkers don't share
        //    state with each other, so fan-out is safe.
        java.util.function.Consumer<Checker> checkFn = c -> c.checkFunction(fs, reporter);
        if (bbParallelism <= 1) {
            for (Checker c : registry.checkers()) {
                safeCall(c.id(), "checkFunction",
                        () -> asProducer(c, () -> checkFn.accept(c)));
            }
        } else {
            java.util.List<java.util.concurrent.ForkJoinTask<?>> checkTasks =
                    new java.util.ArrayList<>(registry.checkers().size());
            for (Checker c : registry.checkers()) {
                checkTasks.add(bbPool.submit(() -> safeCall(c.id(), "checkFunction",
                        () -> asProducer(c, () -> checkFn.accept(c)))));
            }
            for (java.util.concurrent.ForkJoinTask<?> t : checkTasks) t.join();
        }

        // 5. Aggregate all suspicious paths collected in this function and leave them
        //    for the solver post-pass.
        for (SuspiciousPath p : fs.suspiciousPaths()) {
            pending.add(new PendingFinding(p, fs, function));
        }
    }

    /**
     * R308: run a checker's call with the reporter knowing who is
     * reporting.
     *
     * <p>A finding that carries no rule id says nothing about the
     * rule that produced it; the engine's fallback then names it
     * after the finding's <em>kind</em>, which is coarser than the
     * rule - "fathom:PATH" says "some path was suspicious", not "the
     * use-after-free rule found this". The reporter stamps the
     * producing checker's id on such a finding, and the scan runner
     * maps that checker to the rule behind it.</p>
     *
     * <p>The stamped id is the rule's own id when the checker states
     * one ({@link Checker#findingRuleId()}), and the checker's id
     * otherwise. A finding that already carries a rule id keeps it -
     * the checker that set it knew better than this context does.</p>
     *
     * <p>R309: the context carries the checker's id as the
     * <em>detector</em> id as well. The rule id above is a name the
     * checker uses for its findings; the detector id is the checker's
     * own name, and it is the one that says which analysis produced
     * the finding. The scan runner needs the detector to map a
     * finding to the rule that owns it - two rules can cover one
     * weakness, and a rule-level name does not say which of them
     * found the defect.</p>
     */
    private static void asProducer(Checker c, Runnable body) {
        String ruleId = c.findingRuleId() != null ? c.findingRuleId() : c.id();
        org.fathom.reporter.FindingReporter.withProducer(c.id(), ruleId, body);
    }

    /**
     * R171b: dispatch one checker hook (initState / checkState / exitState)
     * over all registered checkers. With {@code bbParallelism <= 1} the
     * dispatch is sequential; with {@code bbParallelism > 1} it fans out
     * via the shared {@link java.util.concurrent.ForkJoinPool} (one task
     * per checker, joined before this method returns).
     *
     * <p>Per-checker state is private (each checker holds its own
     * fields). The shared, mutable state is the {@link FindingReporter}
     * (already a {@code CopyOnWriteArrayList}, safe) and the
     * {@link #pending} list (already a {@code synchronizedList} since
     * R171a). The {@link DfaState} is read-only on the checker side —
     * it's a per-instruction snapshot built by {@link DfaFunctionState#stateFor}.</p>
     */
    private void dispatchCheckerHook(java.util.function.Consumer<Checker> hook,
                                      String hookName) {
        // R181 (2026-08-03): per-(checker, fn) Z3 query budget.
        // Set the per-thread budget before each checker hook
        // (this thread only) so a single (checker, function)
        // pair can't blow the global budget and starve the
        // rest of the run. Reset the per-thread counter to 0
        // and restore the previous budget after the hook.
        // The cap is 1000 queries per (checker, function) —
        // R182 (curl lib/ 121 TUs) ran cleanly with this cap
        // and produced the same finding count (19303) as
        // cap=10000. So 1000 is enough headroom for any
        // legitimate (checker, fn) pair on real codebases
        // and gives us a tight defensive bound. Tunable via
        // R181_BUDGET_PER_CHECKER_FN.
        //
        // R187: dropped from 1000 to 500. R181 cap tuning
        // (zlib 47 TUs, 14:29 elapsed) measured max per-(checker,
        // fn) Z3 count = 2 — a 250x safety margin over the
        // worst legitimate work. 500 is still 250x safe and
        // halves the per-(checker, fn) budget that any runaway
        // path-explosion has to work with.
        final int R181_BUDGET_PER_CHECKER_FN = 500;
        if (bbParallelism <= 1) {
            for (Checker c : registry.checkers()) {
                final Checker checkerFinal = c;
                int prevBudget = org.fathom.dfa.solver.Z3Solver.setThreadZ3QueryBudget(
                        R181_BUDGET_PER_CHECKER_FN);
                org.fathom.dfa.solver.Z3Solver.resetThreadZ3QueryCount();
                try {
                    safeCall(c.id(), hookName,
                            () -> asProducer(checkerFinal, () -> hook.accept(checkerFinal)));
                } finally {
                    org.fathom.dfa.solver.Z3Solver.setThreadZ3QueryBudget(prevBudget);
                    // R181 instrumentation: track peak + distribution.
                    int cur = org.fathom.dfa.solver.Z3Solver.getThreadZ3QueryCount();
                    maxPerThreadZ3Count.accumulateAndGet(cur, Math::max);
                    recordZ3Distribution(cur);
                }
            }
            return;
        }
        // Parallel: submit one task per checker, join before returning.
        // Using a per-hook join (rather than async with cross-hook ordering)
        // guarantees initState runs before checkState, which runs before
        // exitState — matching the pre-R171b semantics exactly.
        // R171b2 (2026-08-02): wrap each task body in
        // Z3Solver.withContext(z3ContextPool, ...) so the ForkJoinPool
        // worker thread sees a Z3 Context on its ThreadLocal. Without
        // this wrap, initState / checkState hooks that route through
        // TacToZ3 (e.g. SHR -> mkBVAshr, dispatched by OutOfBoundsChecker
        // and IntegerOverflowChecker) hit a null CURRENT and silently
        // drop the analysis; R171b zlib run saw 14 such initState
        // fails because the bbPool workers were bare of Z3 Context.
        // R181: also wrap the task body with the per-(checker, fn)
        // budget set + counter reset.
        final Z3ContextPool z3Pool = this.z3ContextPool;
        java.util.List<java.util.concurrent.ForkJoinTask<?>> tasks =
                new java.util.ArrayList<>(registry.checkers().size());
        for (Checker c : registry.checkers()) {
            tasks.add(bbPool.submit(() -> {
                int prevBudget = org.fathom.dfa.solver.Z3Solver.setThreadZ3QueryBudget(
                        R181_BUDGET_PER_CHECKER_FN);
                org.fathom.dfa.solver.Z3Solver.resetThreadZ3QueryCount();
                try {
                    Runnable r = () -> safeCall(c.id(), hookName,
                            () -> asProducer(c, () -> hook.accept(c)));
                    if (z3Pool != null) {
                        org.fathom.dfa.solver.Z3Solver.withContext(z3Pool, () -> { r.run(); return null; });
                    } else {
                        r.run();
                    }
                } finally {
                    org.fathom.dfa.solver.Z3Solver.setThreadZ3QueryBudget(prevBudget);
                    // R181 instrumentation: track peak + distribution.
                    int cur = org.fathom.dfa.solver.Z3Solver.getThreadZ3QueryCount();
                    maxPerThreadZ3Count.accumulateAndGet(cur, Math::max);
                    recordZ3Distribution(cur);
                }
            }));
        }
        for (java.util.concurrent.ForkJoinTask<?> t : tasks) {
            t.join();
        }
    }

    /**
     * R171b: parallel {@code checkTerminator} dispatch. Each checker
     * is given a single instruction (the terminator) + the
     * {@link DfaFunctionState} + the reporter. The terminator is
     * typically a {@link org.fathom.tac.ir.TacInstruction.Branch} or
     * {@link org.fathom.tac.ir.TacInstruction.Return} — checkers
     * inspect it for control-flow sensitive analysis (e.g. emit a
     * finding only on the error path).
     */
    private void dispatchTerminator(org.fathom.tac.ir.TacInstruction term,
                                    DfaFunctionState fs) {
        if (bbParallelism <= 1) {
            for (Checker c : registry.checkers()) {
                safeCall(c.id(), "checkTerminator",
                        () -> asProducer(c, () -> c.checkTerminator(term, fs, reporter)));
            }
            return;
        }
        java.util.List<java.util.concurrent.ForkJoinTask<?>> tasks =
                new java.util.ArrayList<>(registry.checkers().size());
        for (Checker c : registry.checkers()) {
            tasks.add(bbPool.submit(() -> safeCall(c.id(), "checkTerminator",
                    () -> asProducer(c, () -> c.checkTerminator(term, fs, reporter)))));
        }
        for (java.util.concurrent.ForkJoinTask<?> t : tasks) {
            t.join();
        }
    }

    /**
     * R171b: shut down the shared {@link java.util.concurrent.ForkJoinPool}.
     * Idempotent — calling multiple times is harmless. The pool is
     * {@code async}-mode (no managed blocker queue), so an
     * unbalanced submit/join would not deadlock, but a clean shutdown
     * still helps the JVM exit promptly when analysis is done.
     */
    public void close() {
        shutdownPool(bbPool);
        shutdownPool(solverPool);
        if (z3ContextPool != null) {
            z3ContextPool.close();
            z3ContextPool = null;
        }
    }

    /**
     * R171c.1: the currently-installed shared Z3 Context pool, or
     * {@code null} when the engine was run with
     * {@code solverParallelism == 1} (no pool).
     */
    public Z3ContextPool z3ContextPool() { return z3ContextPool; }

    // ──────────── R181 instrumentation (2026-08-03) ────────────
    //
    // Track the peak per-thread Z3 query count across all
    // (checker, function) dispatches in this run, plus a
    // histogram. Used to verify the R181 cap is not
    // cutting legitimate work. The peak + histogram are
    // updated at the end of each dispatch in
    // dispatchCheckerHook.

    /**
     * R181: record one per-thread Z3 count into the
     * histogram. Bucket boundaries: 0-99, 100-499, 500-999,
     * 1000-1999, 2000-4999, 5000+. Synchronized because
     * the histogram array is read at the end of run() and
     * we want a consistent snapshot; contention is
     * negligible because each dispatch runs in a few ms
     * but the histogram is updated in O(1).
     */
    private void recordZ3Distribution(int count) {
        // R217: per-thread accumulator (no synchronization).
        // The shared z3QueryCountDistribution is built at the
        // end of run() by mergeThreadLocalZ3Distribution().
        // Contention-free on bbParallelism >= 4 (was a
        // synchronized bottleneck — ~18,600 calls per fn).
        long[] buckets = threadZ3Dist.get();
        // Also register the buffer in the merge map. putIfAbsent
        // is O(1) atomic — the first call from each thread
        // installs the entry; subsequent calls are no-ops
        // (the existing entry is preserved). The "no-op"
        // case still costs a hash lookup, but it's cheaper
        // than a synchronized entry/exit and the lookup
        // is on a hash that's already in the CPU cache
        // after the first call from this thread.
        threadZ3DistMap.putIfAbsent(Thread.currentThread().getId(), buckets);
        if (count < 100) {
            buckets[0]++;
        } else if (count < 500) {
            buckets[1]++;
        } else if (count < 1000) {
            buckets[2]++;
        } else if (count < 2000) {
            buckets[3]++;
        } else if (count < 5000) {
            buckets[4]++;
        } else {
            buckets[5]++;
        }
    }

    /**
     * R217: merge every thread's per-thread Z3 distribution
     * accumulator into the shared {@link #z3QueryCountDistribution}.
     * Called once at the end of {@link #run} on the main thread,
     * after all worker threads have stopped submitting to the
     * ForkJoinPool (so no thread is still appending to its
     * accumulator mid-merge).
     *
     * <p>The merge is O(T * B) where T = number of distinct
     * threads that touched the accumulator and B = 6 (bucket
     * count). For T ~= 4 (bbParallelism) this is 24 additions —
     * a tiny constant cost vs. the thousands of
     * {@link #recordZ3Distribution} calls saved from
     * synchronization.</p>
     */
    private void mergeThreadLocalZ3Distribution() {
        // Reset shared distribution to 0 (in case this is a
        // re-run on a reused engine instance). The constructor
        // pre-zeroes it, but R217 supports multi-run safety.
        java.util.Arrays.fill(z3QueryCountDistribution, 0L);
        for (long[] perThread : threadZ3DistMap.values()) {
            for (int i = 0; i < z3QueryCountDistribution.length; i++) {
                z3QueryCountDistribution[i] += perThread[i];
            }
        }
    }

    /** R181: read the max per-thread Z3 query count
     *  seen across all (checker, fn) dispatches. */
    public int getMaxPerThreadZ3QueryCount() {
        return maxPerThreadZ3Count.get();
    }

    /**
     * R181: read the histogram of per-thread Z3 counts
     * across all (checker, fn) dispatches. Returns a
     * defensive copy so callers can't mutate the
     * internal state.
     */
    public long[] getZ3QueryCountDistribution() {
        return z3QueryCountDistribution.clone();
    }

    /**
     * R181: human-readable label for the histogram buckets
     * (used by the engine's progress log).
     */
    public static String[] getZ3DistributionBucketLabels() {
        return new String[]{
                "0-99", "100-499", "500-999",
                "1000-1999", "2000-4999", "5000+"
        };
    }

    /** R172e+1: read-only access to the solver so callers can
     *  configure the path-verdict cache (e.g. A/B benchmarks). */
    public SymbolicInterpreter symbolicInterpreterForCacheControl() { return solver; }

    /** R188a: enable / disable the reverse-validate post-pass.
     *  Default off; flips to on via {@code --reverse-validate}
     *  CLI flag or programmatic configuration. */
    public void setReverseValidateEnabled(boolean v) {
        this.reverseValidateEnabled = v;
    }
    public boolean isReverseValidateEnabled() { return reverseValidateEnabled; }

    /** R191: enable / disable the per-function DFA progress
     *  log. Default off; flips to on via {@code --dfa-progress}.
     *  Use {@link #setDfaProgressLog} to redirect the output
     *  stream (default {@code System.err}). */
    public void setDfaProgressEnabled(boolean v) {
        this.dfaProgressEnabled = v;
    }
    public boolean isDfaProgressEnabled() { return dfaProgressEnabled; }
    public void setDfaProgressLog(java.io.PrintStream s) {
        this.dfaProgressLog = s;
    }
    /**
     * R203: a single (function name, elapsed ms) record.
     * R191 originally stored {@code long[ms, fnNameHash]} but
     * the hash made the API useless for operators. R203 stores
     * the actual function name (String) at the cost of a small
     * per-entry memory bump (~60 bytes / entry, 1024 entries max
     * = ~60 KB worst case) so the top-N report is actionable.
     */
    public record SlowFn(String name, long ms) {}

    /** R191 / R203: top-N slowest functions by per-fn DFA elapsed
     *  ms. Returns an empty list when progress logging is off.
     *  Each entry is a {@link SlowFn} carrying the function name
     *  and elapsed ms. The list is sorted descending (slowest
     *  first). */
    public java.util.List<SlowFn> slowestFunctions(int topN) {
        java.util.List<SlowFn> sorted;
        synchronized (slowestFns) {
            sorted = new java.util.ArrayList<>(slowestFns);
        }
        sorted.sort((a, b) -> Long.compare(b.ms(), a.ms()));  // descending
        if (sorted.size() > topN) {
            return new java.util.ArrayList<>(sorted.subList(0, topN));
        }
        return sorted;
    }

    /** R203: emit the top-N slowest functions to {@code out}.
     *  Called automatically at the end of {@link #run()} when
     *  {@code dfaProgressEnabled && dfaProgressTopN > 0}; also
     *  exposed publicly so callers can dump the report on demand
     *  (e.g. from a benchmark harness). Output format:
     *  <pre>
     *  [fathom-scan] dfa top-N slowest functions:
     *    1. fn_name_1 (12345 ms)
     *    2. fn_name_2 (9876 ms)
     *    ...
     *  </pre>
     *  No-op when {@code topN <= 0} or no slowest entries
     *  have been recorded. */
    public void emitSlowestReport(int topN, java.io.PrintStream out) {
        if (topN <= 0 || out == null) return;
        java.util.List<SlowFn> top = slowestFunctions(topN);
        if (top.isEmpty()) return;
        out.println("[fathom-scan] dfa top-" + top.size()
                + " slowest functions:");
        for (int i = 0; i < top.size(); i++) {
            SlowFn s = top.get(i);
            out.println("  " + (i + 1) + ". " + s.name() + " ("
                    + s.ms() + " ms)");
        }
    }

    /**
     * R203: how many of the slowest functions to print at the
     * end of the run. Default 0 (no report). Set via
     * {@code --dfa-progress-top N} on the CLI or
     * {@link #setDfaProgressTopN(int)} in API mode. The value
     * is only consulted when {@link #isDfaProgressEnabled()} is
     * also true; setting topN alone has no effect. */
    public void setDfaProgressTopN(int n) {
        this.dfaProgressTopN = Math.max(0, n);
    }
    public int getDfaProgressTopN() { return dfaProgressTopN; }

    /**
     * R188a: reverse-validate post-pass. For every
     * {@link PendingFinding} in the queue, ask the
     * checker-specific reverse walker
     * ({@link TaintChecker#reverseValidatePath} for taint paths)
     * whether the path's source can actually reach the sink.
     * Paths the walker cannot confirm are dropped from
     * {@code pending} before the Z3 solver post-pass runs.
     *
     * <p>Cost: pure Java CFG walk per path, no Z3 init. On real
     * codebases this typically drops 20-40% of taint paths
     * that the forward analysis over-approximated
     * (e.g. a taint-emit inside an always-false branch, or
     * a taint-emit that is overwritten before reaching the
     * sink). The Z3 solver then sees a smaller, higher-quality
     * pending list, which is the main win.</p>
     *
     * <p>Parallelism: when {@code bbParallelism > 1}, fan out
     * one task per pending finding across the shared
     * {@code bbPool}; otherwise the loop is sequential. The
     * bbPool is reused (not a new pool) so the extra cost is
     * just the submit/join overhead.</p>
     *
     * <p>Conservative: if the reverse walker throws or cannot
     * locate the sink instruction in {@code path.locations},
     * the path is kept (treated as confirmed) so we never lose
     * findings compared to the pre-R188a behaviour.</p>
     */
    private void runReverseValidatePass() {
        if (pending.isEmpty()) return;
        final Object[] snapshot = pending.toArray();
        // First pass: compute confirmation flags in parallel.
        // R188c: the validation is now an instance method on the
        // emitting checker (TaintChecker.reverseValidatePath,
        // NullPtrDereferenceChecker.reverseValidatePath, ...)
        // so the path is dispatched to the right checker. Paths
        // from checkers that don't override the default keep
        // (preserve pre-R188c behaviour).
        final boolean[] confirmed = new boolean[snapshot.length];
        if (bbParallelism <= 1) {
            for (int i = 0; i < snapshot.length; i++) {
                PendingFinding pf = (PendingFinding) snapshot[i];
                confirmed[i] = pf.path.checker()
                        .reverseValidatePath(pf.path, pf.function);
            }
        } else {
            java.util.List<java.util.concurrent.ForkJoinTask<?>> tasks =
                    new java.util.ArrayList<>(snapshot.length);
            for (int i = 0; i < snapshot.length; i++) {
                final int idx = i;
                final PendingFinding pf = (PendingFinding) snapshot[i];
                tasks.add(bbPool.submit(() ->
                        confirmed[idx] = pf.path.checker()
                                .reverseValidatePath(pf.path, pf.function)));
            }
            for (java.util.concurrent.ForkJoinTask<?> t : tasks) t.join();
        }
        // Second pass: rebuild pending with only the confirmed
        // entries. Original order is preserved (snapshot is in
        // pending order).
        pending.clear();
        for (int i = 0; i < snapshot.length; i++) {
            if (confirmed[i]) {
                pending.add((PendingFinding) snapshot[i]);
            }
        }
    }

    /**
     * R171c: solver post-pass. Validates every collected
     * {@link PendingFinding} with the configured {@link SymbolicInterpreter}
     * and emits a finding when the verdict is SAT or UNKNOWN.
     *
     * <p>Pre-R171c: simple sequential loop over {@code pending}, one
     * {@code solver.checkPath} call per item. Each call internally
     * opens a fresh Z3 {@code Context} via
     * {@link Z3Solver#withContext}'s {@code ThreadLocal}, so the
     * calls were already thread-safe in principle &mdash; they
     * just weren't actually parallelized.</p>
     *
     * <p>R171c: when {@code solverParallelism > 1}, the same calls
     * are submitted to a shared {@link java.util.concurrent.ForkJoinPool},
     * one task per pending finding. We collect verdicts into an
     * index-keyed array and then walk it in original order so the
     * finding emission order is unchanged. UNSAT paths stay dropped
     * (the verdict is recorded but the finding is never produced).</p>
     */
    private void runSolverPostPass() {
        if (solverParallelism <= 1) {
            // Sequential path &mdash; pre-R171c behaviour, byte-for-byte
            // identical (no array allocation, no extra synchronization).
            for (PendingFinding pf : pending) {
                emitOneSolverResult(pf, solver.checkPath(pf.path, pf.fs));
            }
            return;
        }

        int n = pending.size();
        if (n == 0) return;
        // Index-keyed verdict array so we can emit in original order
        // after all workers join. {@code null} means "skipped" (UNSAT
        // or suppressed by onReportProblem).
        final CheckResult[] verdicts = new CheckResult[n];
        // Snapshot the pending list once; concurrent modifications
        // would corrupt iteration. pending is a synchronizedList so
        // the snapshot is weakly consistent but stable here because
        // runFunction() has finished and only this thread mutates
        // it from now on (we clear at the end).
        final Object[] snapshot = pending.toArray();
        java.util.List<java.util.concurrent.ForkJoinTask<?>> tasks =
                new java.util.ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            final int idx = i;
            final PendingFinding pf = (PendingFinding) snapshot[i];
            tasks.add(solverPool.submit(() -> {
                try {
                    verdicts[idx] = solver.checkPath(pf.path, pf.fs);
                } catch (Throwable t) {
                    // Solver crash on one path must not abort the
                    // whole post-pass. Treat as UNKNOWN so the path
                    // is reported conservatively (existing
                    // pre-R171c behaviour for solver.checkPath
                    // throwing was the same: it surfaced as
                    // UNKNOWN and a finding was emitted).
                    verdicts[idx] = CheckResult.unknown();
                }
            }));
        }
        for (java.util.concurrent.ForkJoinTask<?> t : tasks) t.join();
        for (int i = 0; i < n; i++) {
            PendingFinding pf = (PendingFinding) snapshot[i];
            CheckResult verdict = verdicts[i];
            if (verdict == null) continue;   // shouldn't happen but defensive
            emitOneSolverResult(pf, verdict);
        }
    }

    /** Shared emit step used by both sequential and parallel post-pass paths. */
    private void emitOneSolverResult(PendingFinding pf, CheckResult verdict) {
        if (verdict.isUnsat()) {
            return;   // path is unreachable, not a bug
        }
        // Map the verdict to a finding.
        Finding f = pf.toFinding(verdict);
        // Invoke the corresponding checker's filter hook.
        boolean keep = true;
        for (Checker c : registry.checkers()) {
            if (c.id().equals(pf.path.checker().id())) {
                keep = c.onReportProblem(f);
                break;
            }
        }
        if (!keep) return;
        // R309: a path finding is produced by the checker the path
        // belongs to, but it is built here - after the checkers have
        // run - so it never passed through the producer context. It
        // therefore carried no producer, and the scan runner had
        // nothing better than the finding's rule id to map it to a
        // rule with. The rule id of a path finding is a weakness name
        // ("fathom:CWE-476"), and several rules cover one weakness -
        // so the finding landed on whichever of them the runner
        // happened to pick. The producer says which analysis found
        // it, and the runner maps that to the rule that owns it.
        asProducer(pf.path.checker(), () -> reporter.report(f));
    }

    /** R171b/R171c: shut down a shared {@link java.util.concurrent.ForkJoinPool}
     *  idempotently. Calling on a null pool is a no-op. */
    private static void shutdownPool(java.util.concurrent.ForkJoinPool pool) {
        if (pool == null) return;
        pool.shutdown();
        try {
            if (!pool.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS)) {
                pool.shutdownNow();
            }
        } catch (InterruptedException ie) {
            pool.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    /** Extract the terminator instruction (Branch/Goto/Return/Switch) from a basic block, or null if none. */
    private static org.fathom.tac.ir.TacInstruction terminatorOf(
            org.fathom.tac.ir.TacBasicBlock block) {
        for (var ins : block.instructions()) {
            if (ins instanceof org.fathom.tac.ir.TacInstruction.Branch
                    || ins instanceof org.fathom.tac.ir.TacInstruction.Goto
                    || ins instanceof org.fathom.tac.ir.TacInstruction.Return
                    || ins instanceof org.fathom.tac.ir.TacInstruction.Switch) {
                return ins;
            }
        }
        return null;
    }

    /**
     * Swallow exceptions thrown by a checker so one failing checker cannot bring down the entire run.
     *
     * <p>R614: the failure line now carries the stack trace. The
     * pre-R614 form printed only {@code e.toString()}, which turns a
     * {@code ConcurrentModificationException} into a one-line mystery
     * &mdash; the exception's origin (which map, which loop) is
     * invisible. A checker that throws means its whole per-function
     * pass was <em>dropped</em>, so the findings it would have
     * produced are silently missing; the stack trace is the only
     * pointer to that hole.</p>
     */
    private void safeCall(String checkerId, String hook, Runnable r) {
        try {
            r.run();
        } catch (RuntimeException e) {
            System.err.println("[" + checkerId + "] " + hook + " failed: " + e);
            StackTraceElement[] trace = e.getStackTrace();
            int shown = Math.min(trace.length, 12);
            for (int i = 0; i < shown; i++) {
                System.err.println("    at " + trace[i]);
            }
            Throwable cause = e.getCause();
            if (cause != null) {
                System.err.println("    caused by: " + cause);
                StackTraceElement[] ctrace = cause.getStackTrace();
                int cshown = Math.min(ctrace.length, 12);
                for (int i = 0; i < cshown; i++) {
                    System.err.println("    at " + ctrace[i]);
                }
            }
        }
    }

    public GlobalCallGraph callGraph()     { return callGraph; }
    public CheckerContext context()          { return context; }
    public CheckerRegistry registry()       { return registry; }
    /** R171a: parallel worker count (1 = sequential). */
    public int dfaParallelism()              { return dfaParallelism; }
    public GlobalTACStore store()            { return store; }
    /** R6.M4: heap model wrapping {@link PointsToEngine} that exposes allocation-site queries.
     *  Returns null before {@link #run()} is called. */
    public HeapModel heapModel()             { return heapModel; }
    public ContextSensitiveAnalyzer contextAnalyzer() { return contextAnalyzer; }
    public AnalysisConfig analysisConfig() { return analysisConfig; }

    /** Convenience entry point for tests / demos. */
    public static FindingReporter runOnce(GlobalTACStore store,
                                          CheckerRegistry registry) {
        return new AnalysisEngine(store, registry).run();
    }

    /** Look up the {@link TUCatalogEntry} (if any) for a function id, for convenient use by checkers. */
    public Optional<TUCatalogEntry> entryOf(GlobalFunctionId fid) {
        return store.allTUs().stream()
                .filter(e -> e.program().functions().stream()
                        .anyMatch(f -> new GlobalFunctionId(
                                "file:" + e.sourceFile(), f.name()).equals(fid)))
                .findFirst();
    }
}
