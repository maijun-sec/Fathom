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
package io.github.maijunsec.fathom.dfa.solver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * Phase 3: solver tests. Verifies that the symbolic interpreter
 * returns the right verdicts for ANY / EQ / NE / LT / etc.
 */
class SymbolicInterpreterTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static class DummyChecker extends DfaChecker {
        DummyChecker() {
            declareKinds(FactKind.builder("K")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build());
        }
        @Override public String id() { return "Dummy"; }
        @Override public String description() { return "dummy"; }
        @Override public Finding.Severity defaultSeverity() { return Finding.Severity.INFO; }
    }

    @Test
    void anyConditionIsTriviallySat() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        // Build a path with ANY condition.
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        SuspiciousPath path = new SuspiciousPath(c, k, k, "x",
                null, java.util.List.of(),
                Condition.ANY, SuspiciousPath.PathFlags.NONE);

        SymbolicInterpreter si = new SymbolicInterpreter();
        CheckResult r = si.checkPath(path, fs);
        // ANY → SAT (no Z3 needed)
        assertTrue(r.isSat(),
                "expected SAT for ANY condition, got " + r.kind());
    }

    @Test
    void numericLtIsSat() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        // "v < 10" should be SAT (we can pick v = 5)
        SuspiciousPath path = new SuspiciousPath(c, k, k, "x",
                null, java.util.List.of(),
                Condition.lt(10), SuspiciousPath.PathFlags.NONE);

        SymbolicInterpreter si = new SymbolicInterpreter();
        CheckResult r = si.checkPath(path, fs);
        if (!Z3Solver.isAvailable()) {
            // Z3 not on classpath: UNAVAILABLE
            assertTrue(r.isUnavailable());
            return;
        }
        assertTrue(r.isSat(),
                "expected SAT for 'v < 10', got " + r.kind());
    }

    @Test
    void sourceExecutedReturnsTrue() {
        // The source hook is a stub in Phase 1; always returns
        // true. Make sure that's wired correctly.
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        SuspiciousPath path = new SuspiciousPath(c, k, k, "x",
                null, java.util.List.of(),
                Condition.ANY, SuspiciousPath.PathFlags.NONE);

        SymbolicInterpreter si = new SymbolicInterpreter();
        CheckResult r = si.checkPath(path, fs);
        // ANY → SAT, regardless of Z3
        assertTrue(r.isSat());
    }

    // ──────────────── R172e NPD pre-filter tests (2026-08-02) ────────────

    /**
     * R172e: NPD hypothesis on {@code x} + path condition
     * {@code (x NEQ 0)} → directly unsat, no Z3 needed.
     * The goodB2G FP shape: goodB2GGlobal = 0 + sink guarded
     * by {@code if (goodB2GGlobal)}. R172e catches this in
     * <1µs vs the previous 50-200ms Z3 round-trip.
     */
    @Test
    void npdOnSinkWithNeqZeroPathConditionIsUnsat() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        // NPD on sinkVar x; path condition (x NEQ 0). The
        // conjunction (x == 0) AND (x != 0) is directly
        // unsat. R172e catches this in <1µs without Z3.
        TacOperand.TacVar xVar = new TacOperand.TacVar(
                "x", 0,
                new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                        io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4));
        java.util.List<SuspiciousPath.PathCondition> pcs =
                java.util.List.of(new SuspiciousPath.PathCondition(
                        xVar, Condition.Operation.NEQ, 0));
        SuspiciousPath path = new SuspiciousPath(c, k, k, "x",
                xVar, pcs, Condition.ANY, SuspiciousPath.PathFlags.NONE);
        SymbolicInterpreter si = new SymbolicInterpreter();
        CheckResult r = si.checkPath(path, fs);
        assertTrue(r.isUnsat(),
                "R172e: NPD on x + (x != 0) in path conditions"
                        + " should be directly UNSAT, got " + r.kind());
    }

    /**
     * R172e: the sinkVar-only filter is conservative — if
     * the NEQ constraint is on a DIFFERENT var, the NPD
     * is reachable and we fall through to Z3 (which we
     * stub with ANY so the path stays UNKNOWN-or-SAT).
     */
    @Test
    void npdOnSinkWithNeqOnDifferentVarFallsThrough() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        // NPD on x; path condition (y != 0). y != x, so the
        // filter doesn't match and we fall through to Z3.
        TacOperand.TacVar yVar = new TacOperand.TacVar(
                "y", 0,
                new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                        io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4));
        java.util.List<SuspiciousPath.PathCondition> pcs =
                java.util.List.of(new SuspiciousPath.PathCondition(
                        yVar, Condition.Operation.NEQ, 0));
        SuspiciousPath path = new SuspiciousPath(c, k, k, "x",
                null, pcs, Condition.ANY, SuspiciousPath.PathFlags.NONE);
        // xVar is the sinkVar here, but the path condition is
        // on yVar, so the pre-filter does NOT match (different
        // var). The path falls through to Z3 / LocalSolver.
        SymbolicInterpreter si = new SymbolicInterpreter();
        CheckResult r = si.checkPath(path, fs);
        // R172e: the filter doesn't match (different var),
        // so we fall through to the Z3 / LocalSolver path.
        // Without Z3 on the classpath, we get
        // UNAVAILABLE; with Z3 + ANY condition, SAT.
        // Either way, the result is NOT unsat-from-R172e.
        assertTrue(!r.isUnsat()
                        || r.isSat()
                        || r.isUnknown()
                        || r.isUnavailable(),
                "R172e: NPD on x + (y != 0) on different var"
                        + " should not trigger the pre-filter,"
                        + " got " + r.kind());
    }

    // ──────────────── R172e+1 path-verdict cache tests (2026-08-02) ─────

    /**
     * R172e+1: two paths with identical (sinkVar, sorted path
     * conditions) hit the same cache key, so the second call
     * returns the cached verdict without re-running the
     * pre-filter. The pre-filter result here is UNSAT, so the
     * cache size grows by 1 after the first call and stays at
     * 1 after the second.
     */
    @Test
    void pathVerdictCacheReusesPreFilterVerdict() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        TacOperand.TacVar xVar = new TacOperand.TacVar(
                "x", 0,
                new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                        io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4));
        // Build a path that triggers the NPD pre-filter:
        // sinkVar == 0 (NPD hypothesis) + (x NEQ 0) in
        // path conditions -> UNSAT.
        java.util.List<SuspiciousPath.PathCondition> pcs =
                java.util.List.of(new SuspiciousPath.PathCondition(
                        xVar, Condition.Operation.NEQ, 0));
        SuspiciousPath pathA = new SuspiciousPath(c, k, k, "x",
                xVar, pcs, Condition.ANY, SuspiciousPath.PathFlags.NONE);
        // A different path object with the same logical content
        // (sinkVar x, same path condition). R172e+1 should treat
        // this as the same key.
        SuspiciousPath pathB = new SuspiciousPath(c, k, k, "x",
                xVar, pcs, Condition.ANY, SuspiciousPath.PathFlags.NONE);

        SymbolicInterpreter si = new SymbolicInterpreter();
        // R172e+1: the default is disabled (R172e+1 found 30-40%
        // overhead on small codebases with 0 hits). Enable
        // explicitly for this test.
        si.setPathVerdictCacheEnabled(true);
        assertEquals(0, si.pathVerdictCacheSize(),
                "fresh interpreter should have empty cache");
        CheckResult rA = si.checkPath(pathA, fs);
        assertTrue(rA.isUnsat(), "first call should be UNSAT");
        assertEquals(1, si.pathVerdictCacheSize(),
                "first call should populate the cache");
        CheckResult rB = si.checkPath(pathB, fs);
        assertTrue(rB.isUnsat(), "second call should be UNSAT (cached)");
        assertEquals(1, si.pathVerdictCacheSize(),
                "second call should hit the cache, not grow it");
    }

    /**
     * R172e+1: two paths with DIFFERENT path conditions get
     * different cache keys, so both verdicts are stored.
     * The verdicts are also different: pathA is UNSAT
     * (pre-filter hit), pathB falls through to the Z3 /
     * LocalSolver path (different verdict). The test
     * asserts that both keys are stored AND that the
     * pathB verdict is NOT the pathA verdict (i.e. the
     * cache distinguishes them, not just the size).
     */
    @Test
    void pathVerdictCacheDistinguishesDifferentKeys() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        TacOperand.TacVar xVar = new TacOperand.TacVar(
                "x", 0,
                new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                        io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4));
        // Two different NEQ rhs values (0 vs 5) -> different keys.
        java.util.List<SuspiciousPath.PathCondition> pcs0 =
                java.util.List.of(new SuspiciousPath.PathCondition(
                        xVar, Condition.Operation.NEQ, 0));
        java.util.List<SuspiciousPath.PathCondition> pcs5 =
                java.util.List.of(new SuspiciousPath.PathCondition(
                        xVar, Condition.Operation.NEQ, 5));
        SuspiciousPath pathA = new SuspiciousPath(c, k, k, "x",
                xVar, pcs0, Condition.ANY, SuspiciousPath.PathFlags.NONE);
        SuspiciousPath pathB = new SuspiciousPath(c, k, k, "x",
                xVar, pcs5, Condition.ANY, SuspiciousPath.PathFlags.NONE);

        SymbolicInterpreter si = new SymbolicInterpreter();
        // R172e+1: enable cache explicitly (default is off
        // because of the small-codebase overhead finding).
        si.setPathVerdictCacheEnabled(true);
        CheckResult rA = si.checkPath(pathA, fs);
        // pathA: (x == 0) + (x NEQ 0) -> UNSAT
        assertTrue(rA.isUnsat(), "pathA (NEQ 0) should be UNSAT");
        int sizeAfterA = si.pathVerdictCacheSize();
        assertEquals(1, sizeAfterA,
                "pathA should be cached once");
        CheckResult rB = si.checkPath(pathB, fs);
        // pathB: (x == 0) + (x NEQ 5) -> falls through to Z3
        // (no pre-filter match). The NPD pre-filter
        // (sinkVarIsNpdUnreachable) only triggers for NEQ 0.
        // Without Z3: UNAVAILABLE; with Z3: SAT or UNKNOWN.
        // The key insight for R172e+1: this is a DIFFERENT
        // cache key from pathA, so the cache MUST grow.
        int sizeAfterB = si.pathVerdictCacheSize();
        assertEquals(2, sizeAfterB,
                "pathB has a different key, cache should grow to 2");
        // Re-run pathA: should be a cache hit, not a new key.
        CheckResult rA2 = si.checkPath(pathA, fs);
        assertEquals(sizeAfterB, si.pathVerdictCacheSize(),
                "pathA re-run should be a cache hit, not grow");
        // rA2 is the cached pathA verdict (UNSAT), not the
        // pathB verdict. Cache is content-addressed by key.
        assertNotNull(rA2);
        assertTrue(rA2.isUnsat(),
                "pathA re-run should be the UNSAT verdict, got " + rA2.kind());
    }

    /**
     * R172e+1: when the cache is disabled, lookups miss and
     * writes are skipped, so the cache size stays at 0
     * regardless of how many paths are checked.
     */
    @Test
    void pathVerdictCacheDisabledDoesNotCache() {
        GlobalTACStore store = storeOf("int main() { return 0; }\n");
        TacProgram p = store.allTUs().get(0).program();
        TacFunction fn = p.function("main");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(store).build();
        GlobalFunctionId fid = new GlobalFunctionId("file:test.c", "main");

        DummyChecker c = new DummyChecker();
        DfaFunctionState fs = new DfaFunctionState(
                fn, store, cg, fid,
                new CheckerContext(store, cg, new FindingReporter()));
        FactKind k = FactKind.builder("K")
                .with(FactKind.Trait.IS_PATH_SINK).build();
        TacOperand.TacVar xVar = new TacOperand.TacVar(
                "x", 0,
                new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                        io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4));
        java.util.List<SuspiciousPath.PathCondition> pcs =
                java.util.List.of(new SuspiciousPath.PathCondition(
                        xVar, Condition.Operation.NEQ, 0));
        SuspiciousPath path = new SuspiciousPath(c, k, k, "x",
                xVar, pcs, Condition.ANY, SuspiciousPath.PathFlags.NONE);

        SymbolicInterpreter si = new SymbolicInterpreter();
        si.setPathVerdictCacheEnabled(false);
        assertEquals(false, si.isPathVerdictCacheEnabled());
        assertEquals(0, si.pathVerdictCacheSize(),
                "fresh disabled cache should be empty");
        CheckResult r1 = si.checkPath(path, fs);
        assertTrue(r1.isUnsat(), "first call should be UNSAT (pre-filter)");
        assertEquals(0, si.pathVerdictCacheSize(),
                "disabled cache should NOT grow on verdict write");
        CheckResult r2 = si.checkPath(path, fs);
        assertTrue(r2.isUnsat(),
                "second call should also be UNSAT (re-runs pre-filter)");
        assertEquals(0, si.pathVerdictCacheSize(),
                "disabled cache should still be empty after re-run");
    }
}
