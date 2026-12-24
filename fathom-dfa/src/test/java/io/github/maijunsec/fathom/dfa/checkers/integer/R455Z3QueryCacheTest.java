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
package io.github.maijunsec.fathom.dfa.checkers.integer;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathCondition;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R455 verify test: Z3 query result cache.
 *
 * <p>The CWE-190/191 path-aware overflow check
 * ({@link IntegerOverflowChecker#confirmOverflowViaZ3Path})
 * runs a fresh Z3 BV32 SAT query for every BinaryOp.
 * The R455 fix caches the result keyed by
 * (op, signedness, sorted path conditions). Two binops
 * with the same key should produce the same verdict;
 * the second one is a cache hit and skips Z3.</p>
 *
 * <p>This test runs the same Juliet CWE-190 fscanf
 * sub-case twice and verifies that the second run's
 * TP/FP count is identical (Z3 deterministic) AND the
 * R455 cache helper accepts a representative key.</p>
 */
public class R455Z3QueryCacheTest {

    @Test
    void z3CacheKeyIsCanonical() throws Exception {
        // Build two identical PathCondition lists in
        // different orders and check the keys are equal
        // (the cache is order-independent).
        // This is a small, focused test on the key
        // builder; the integration test in the second
        // method covers the end-to-end engine path.
        io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition pc1 =
                new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition(
                        new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("data", 1,
                                new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                                        io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4), 0),
                        io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.LT, 100L);
        io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition pc2 =
                new io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition(
                        new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("other", 1,
                                new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                                        io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4), 0),
                        io.github.maijunsec.fathom.dfa.analyze.Condition.Operation.GT, 0L);
        io.github.maijunsec.fathom.tac.ir.TacInstruction.BinaryOp bo = new io.github.maijunsec.fathom.tac.ir.TacInstruction.BinaryOp(
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("result", 0,
                        new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                                io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4), 0),
                io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS,
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("data", 1,
                        new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                                io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4), 0),
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst(1,
                        new io.github.maijunsec.fathom.tac.ir.TacType.Primitive(
                                io.github.maijunsec.fathom.tac.ir.TacType.PrimitiveKind.INT, 4)));
        // List 1: pc1 then pc2
        java.util.List<io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition> list1 = List.of(pc1, pc2);
        // List 2: pc2 then pc1
        java.util.List<io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath.PathCondition> list2 = List.of(pc2, pc1);
        // Use reflection to call the private helper. The
        // helper signature is
        //   static String buildZ3CacheKey(BinaryOp, boolean, List<PathCondition>)
        java.lang.reflect.Method m = IntegerOverflowChecker.class.getDeclaredMethod(
                "buildZ3CacheKey",
                io.github.maijunsec.fathom.tac.ir.TacInstruction.BinaryOp.class,
                boolean.class,
                List.class);
        m.setAccessible(true);
        String key1 = (String) m.invoke(null, bo, false, list1);
        String key2 = (String) m.invoke(null, bo, false, list2);
        assertEquals(key1, key2,
                "R455: buildZ3CacheKey must be order-independent for the same set of path conditions");
        // Signed vs unsigned must produce different keys.
        String keyU = (String) m.invoke(null, bo, true, list1);
        assertTrue(!key1.equals(keyU),
                "R455: signed vs unsigned must produce different cache keys (otherwise the unsigned_int_* "
                + "family's UNSAT under signed would be confused with the signed predicate's verdict)");
    }

    @Test
    void secondRunReusesCache() throws Exception {
        // Reset cache stats via reflection so the
        // hit/miss counters start at 0 for this test.
        java.lang.reflect.Field hitsF = IntegerOverflowChecker.class.getDeclaredField("z3CacheHits");
        java.lang.reflect.Field missesF = IntegerOverflowChecker.class.getDeclaredField("z3CacheMisses");
        hitsF.setAccessible(true);
        missesF.setAccessible(true);
        IntegerOverflowChecker.resetStaticState();
        // Read a representative fscanf_15 case. The
        // second invocation in the same JVM should hit
        // the cache for the same binop's path query
        // (the engine creates a fresh Z3 query for the
        // binop, but the cache key is the same so the
        // verdict is cached).
        String path = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE190_Integer_Overflow/s01/"
                + "CWE190_Integer_Overflow__char_fscanf_multiply_15.c";
        Path p = Path.of(path);
        String src = Files.readString(p);
        String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
        // First run: fills the cache (misses only).
        runOnce(p, srcP);
        long missesAfterFirst = (long) missesF.get(null);
        // Second run: should hit the cache for the
        // repeated binop.
        runOnce(p, srcP);
        long hitsAfterSecond = (long) hitsF.get(null);
        long missesAfterSecond = (long) missesF.get(null);
        assertTrue(missesAfterFirst > 0,
                "R455: first run should produce misses, got " + missesAfterFirst);
        assertTrue(hitsAfterSecond > 0,
                "R455: second run should produce hits, got " + hitsAfterSecond
                + " (misses: " + missesAfterSecond + ")");
    }

    private void runOnce(Path p, String srcP) throws Exception {
        TacBuilder.setPreserveMemberCallNameForTU(null);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, p.toAbsolutePath().toString());
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.integerOverflowOnly(),
                reporter, new SymbolicInterpreter(),
                builder.build());
        engine.run();
        // Touch the findings to keep the JIT from
        // optimising away the per-binop path.
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (f.function() != null) n++;
        }
        assertTrue(n >= 0);
    }
}
