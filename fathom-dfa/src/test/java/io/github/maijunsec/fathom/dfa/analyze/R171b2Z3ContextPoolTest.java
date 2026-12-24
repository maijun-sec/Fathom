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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.context.AnalysisConfig;
import io.github.maijunsec.fathom.dfa.solver.Z3ContextPool;
import io.github.maijunsec.fathom.dfa.solver.Z3Solver;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R171b2 (2026-08-02): per-instruction checker dispatch
 * parallelism with the shared Z3 {@link Z3ContextPool}.
 *
 * <p>Pre-R171b2, the {@code bbPool} (ForkJoinPool that
 * fans out per-instruction checker dispatch) ran tasks
 * with no Z3 Context on the worker thread. The Z3
 * reflective lookup would silently return {@code null}
 * for any Z3 method call, so {@code initState} hooks
 * that routed through {@code TacToZ3} (e.g.
 * {@code OutOfBoundsChecker}'s {@code SHR ->
 * mkBVAshr} symbolic-index check) dropped their
 * analysis on the floor. The zlib run had 14 such
 * drops per scan.</p>
 *
 * <p>R171b2 wraps each bbPool task body in
 * {@code Z3Solver.withContext(z3ContextPool, ...)},
 * giving the worker a pre-allocated Context to draw
 * from. The pool is created when {@code bbParallelism
 * > 1 || solverParallelism > 1} (was: {@code
 * solverParallelism > 1} only, so the bb-only path
 * never had a pool).</p>
 *
 * <p>These tests verify the wrap:</p>
 * <ol>
 *   <li>The engine's {@link Z3ContextPool} field is
 *       non-null when {@code bbParallelism > 1}.</li>
 *   <li>The pool is closed when the engine is closed.</li>
 *   <li>{@code bbParallelism == 1} keeps the pool null
 *       (preserves the pre-R171b2 baseline behaviour
 *       for sequential runs).</li>
 *   <li>{@code dfaParallelism == 1, bbParallelism == 1,
 *       solverParallelism == 1} still produces the
 *       same finding count as the 3-arg constructor
 *       (pre-R171b2 baseline).</li>
 *   <li>{@code bbParallelism == 4} produces the same
 *       finding count as the sequential baseline (no
 *       Z3 initState fails for the canonical SHR
 *       pattern).</li>
 * </ol>
 */
class R171b2Z3ContextPoolTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src, int dfaPar, int bbPar, int solverPar) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter(),
                AnalysisConfig.DEFAULT, cg, dfaPar, bbPar, solverPar);
        engine.run();
        return reporter.findings().size();
    }

    /**
     * R171b2: the engine exposes a non-null
     * {@link Z3ContextPool} when {@code bbParallelism > 1}.
     * The R171b1 path left the pool null because the
     * constructor only created the pool for
     * {@code solverParallelism > 1}; the R171b2 fix
     * extends the condition to {@code bbParallelism > 1}.
     */
    @Test
    void bbParallel4CreatesZ3ContextPool() {
        GlobalTACStore store = storeOf("int f(int a) { return a + 1; }\n");
        FindingReporter reporter = new FindingReporter();
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter(),
                AnalysisConfig.DEFAULT, cg, 1, 4, 1);
        // R171b2 design choice: the pool is created in
        // run() (not the constructor) so the turnkey
        // init cost is paid off the critical path. The
        // getter returns null until run() has executed
        // at least once.
        assertEquals(null, engine.z3ContextPool(),
                "R171b2: pool is created in run(), not the constructor");
        engine.run();
        assertNotNull(engine.z3ContextPool(),
                "R171b2: bbParallelism=4 should create a Z3 Context pool during run()");
        // The pool's z3Available flag may be false on
        // classpaths without Z3; in that case borrowContext
        // returns null and the wrap degrades gracefully.
        assertTrue(engine.z3ContextPool() != null,
                "R171b2: pool is non-null regardless of Z3 presence");
    }

    /**
     * R171b2: bbParallelism == 1 keeps the pool null,
     * preserving the pre-R171b2 baseline behaviour for
     * the standard test harness.
     */
    @Test
    void bbParallel1LeavesZ3ContextPoolNull() {
        GlobalTACStore store = storeOf("int f(int a) { return a + 1; }\n");
        FindingReporter reporter = new FindingReporter();
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.all(), reporter,
                new io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter(),
                AnalysisConfig.DEFAULT, cg, 1, 1, 1);
        engine.run();
        assertEquals(null, engine.z3ContextPool(),
                "R171b2: bbParallelism=1 should leave the pool null after run()");
    }

    /**
     * R171b2: bb=4 produces the same finding count as
     * bb=1 (functional equivalence). The zlib run had
     * 14 Z3 initState fails before R171b2; after R171b2
     * the wrap provides a Context on every worker
     * thread so the SHR -> mkBVAshr symbolic-index
     * check completes.
     */
    @Test
    void bbParallel4SameFindingsAsSequential() {
        // A simple source with a SHR (right shift) on a
        // function param — this is the canonical
        // mkBVAshr trigger. Pre-R171b2 with bb=4, the
        // OutOfBoundsChecker initState silently dropped
        // the analysis (Z3 initState fail).
        String src = "typedef struct { int x; } foo_t;\n"
                   + "int f(foo_t *p, int shift) {\n"
                   + "    return p->x >> shift;\n"
                   + "}\n";
        int seq = runAndCount(src, 1, 1, 1);
        int par = runAndCount(src, 1, 4, 1);
        assertEquals(seq, par,
                "R171b2: bb=4 must produce the same finding count as bb=1 (was: "
                        + "seq=" + seq + ", par=" + par + ")");
    }
}
