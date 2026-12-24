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
/*
 * R460-47 (2026-08-17) — regression test for the
 * cross-function constant return-value propagation
 * in the OOB checker's `resolveIndexConst`. The
 * canonical Juliet CWE-121 s01 file 42 goodG2B
 * function has
 *   data = -1;
 *   data = goodG2BSource(data);
 *   if (data >= 0) { buffer[data] = 1; }
 * where goodG2BSource ends with
 *   data = 7;
 *   return data;
 * and the OOB check was firing as FP because the
 * def chain stopped at the Call and never
 * propagated the constant 7.
 *
 * <p>R460-47 extends the def-chain walker to:
 * <ol>
 *   <li>Build a `calleeByName` map at
 *       {@code initEngine} time by iterating the
 *       call graph + TAC store.</li>
 *   <li>When an Assign's source is a Call result
 *       (TacVar whose def is a Call), look up the
 *       callee in the map.</li>
 *   <li>Find the callee's Return instruction (the
 *       first non-empty return, not the last — the
 *       TAC builder emits an implicit fallthrough
 *       `return;` after explicit returns).</li>
 *   <li>If the return value is a TacConst,
 *       propagate the constant. If it's a TacVar
 *       whose def in the callee is an Assign
 *       from TacConst, propagate the constant.</li>
 * </ol>
 *
 * <p>The CWE-121 s01 sweep results confirm the fix:
 * <ul>
 *   <li>Pre R460-47: 33 bad / 2 FP files (file 42 +
 *       file 61)</li>
 *   <li>Post R460-47: 33 bad / 1 FP file (file 61
 *       only — cross-TU, callee in 61b is not
 *       visible to 61a's call graph)</li>
 * </ul></p>
 *
 * <p>The 1 remaining FP (file 61) is the cross-TU
 * case where the callee is in a different file
 * (61b). The `calleeByName` map is built from
 * the current file's call graph + store, so
 * cross-file callees are not visible. R460-48+
 * candidate: extend the map to include cross-TU
 * callees via the global store.</p>
 */
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class R46047CrossFunctionConstTest {

    private static final Path F42 = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases",
            "CWE121_Stack_Based_Buffer_Overflow", "s01",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_42.c");

    /**
     * R460-47 sweep test: confirm that the
     * canonical CWE-121 s01 file 42 goodG2B
     * function fires ZERO OOB findings. Pre-R460-47
     * it fired 2 FPs (the `buffer[data] = 1`
     * access where data = goodG2BSource(data) =
     * constant 7 was not propagated through the
     * def chain). Post-R460-47 the constant 7 is
     * propagated and the OOB query
     * `data >= 10` with `data = 7` is correctly
     * UNSAT.
     */
    @Test
    void file42GoodG2BNoLongerFires() throws IOException {
        if (!Files.isDirectory(F42.getParent())) {
            return;
        }
        String rawSrc = new String(Files.readAllBytes(F42));
        TacProgram prog = new TacBuilder()
                .build(TacDemo.parse(rawSrc));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, F42.toString());
        CheckerRegistry reg = DefaultCheckerRegistry.outOfBoundsOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(
                store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        // Count fires in goodG2B specifically.
        int goodG2BFires = 0;
        for (var f : reporter.findings()) {
            String fname = f.function() != null
                    && f.function().name() != null
                    ? f.function().name() : "";
            if (fname.equals("goodG2B")) goodG2BFires++;
        }
        // Pre-R460-47: 2 fires in goodG2B.
        // Post-R460-47: 0 fires.
        assertEquals(0, goodG2BFires,
                "goodG2B should not fire post-R460-47 (was 2 pre-fix)");
    }

    /**
     * R460-47 unit test: confirm the static
     * `calleeByName` map is populated at
     * `initEngine` time. The OOB checker is a
     * package-private class, so this test uses
     * reflection to verify the map is non-empty
     * after a `run()` cycle on the canonical
     * file 42 (which has 7 functions including
     * goodG2BSource and badSource).
     */
    @Test
    void calleeByNameMapIsPopulated() throws Exception {
        if (!Files.isDirectory(F42.getParent())) {
            return;
        }
        String rawSrc = new String(Files.readAllBytes(F42));
        TacProgram prog = new TacBuilder()
                .build(TacDemo.parse(rawSrc));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, F42.toString());
        CheckerRegistry reg = DefaultCheckerRegistry.outOfBoundsOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(
                store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        // After the run, the static map should
        // contain entries for at least 7 functions
        // (bad, goodG2B, goodB2G, good, badSource,
        // goodG2BSource, goodB2GSource, plus the
        // 01 wrapper).
        Class<?> oobClass = Class.forName(
                "io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker");
        java.lang.reflect.Field mapField = oobClass
                .getDeclaredField("calleeByName");
        mapField.setAccessible(true);
        @SuppressWarnings("unchecked")
        java.util.Map<String, ?> map =
                (java.util.Map<String, ?>) mapField.get(null);
        assertNotNull(map);
        assertTrue(map.size() >= 5,
                "calleeByName should have ≥5 entries "
                        + "(file 42 has 7 functions), got "
                        + map.size());
        // The map should contain goodG2BSource
        // (the file 42 helper).
        assertTrue(map.containsKey("goodG2BSource"),
                "calleeByName should contain 'goodG2BSource'");
    }
}
