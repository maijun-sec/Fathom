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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R453 (2026-08-10) — C++ {@code new T[N]} size tracking
 * regression test. The CWE-122 cpp_dest_char_ family
 * (heap OOB via {@code new char[50]} + strcat) had
 * TP=0 pre-R453 because:
 *
 * <ol>
 *   <li>The pre-R453 translator dropped the {@code [N]}
 *       dimension from {@code new T[N]} and emitted
 *       {@code alloc_0 = new T()} with only the element
 *       type. The OOB checker's BufferSizeResolver then had
 *       no bound to record for the destination, and the
 *       strcat path bailed to UNKNOWN.</li>
 *   <li>The C++ test runner's per-family attribution
 *       missed the short-name {@code void bad()} function
 *       (the cwe-prefixed regex scanner skipped it) so
 *       even when the OOB checker fired after the IR fix,
 *       the per-family metric didn't pick up the finding.</li>
 * </ol>
 *
 * <p>This test exercises both layers end-to-end on the
 * canonical cpp_dest_char_cat_01 file and asserts:</p>
 *
 * <ol>
 *   <li>The IR carries the array dimension on the dst
 *       TacVar's type (Pointer(Array(T, N))).</li>
 *   <li>The OOB checker's BufferSizeResolver reports the
 *       size (50 for the bad case, 100 for goodG2B).</li>
 *   <li>The OOB checker's strcat path fires on the bad
 *       case (50-byte dest + 99-char source = OOB) and
 *       does NOT fire on the goodG2B case (100-byte dest
 *       + 99-char source = safe).</li>
 *   <li>The finding is on a function named "bad" (not
 *       the CWE-prefixed long form) — this is the short
 *       name the R453 test-runner attribution fix relies
 *       on to credit the cpp_dest_char_ per-family bucket
 *       with the TP.</li>
 * </ol>
 */
public class R453Cwe122CppDestSizeRegressionTest {

    private static final String ROOT =
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases";

    @Test
    public void r453CppDestCharCat01SizeAndFire() throws IOException {
        Path p = Path.of(ROOT, "CWE122_Heap_Based_Buffer_Overflow", "s05",
                "CWE122_Heap_Based_Buffer_Overflow__cpp_dest_char_cat_01.cpp");
        Assumptions.assumeTrue(Files.isRegularFile(p), "missing: " + p);

        String code = Files.readString(p);
        String snippet = JulietSupport.withHeader(code, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));

        // 1. R453 IR: dst's type carries the [N] dimension.
        TacFunction badFn = findFunction(prog, "bad");
        assertNotNull(badFn, "bad() not found in IR");
        TacInstruction.Alloc badAlloc = findAlloc(badFn);
        assertNotNull(badAlloc, badFn.name() + " has no Alloc");
        TacOperand.TacVar allocDst = (TacOperand.TacVar) badAlloc.target();
        assertTrue(allocDst.type() instanceof TacType.Pointer,
                allocDst + " type is not Pointer: " + allocDst.type());
        TacType.Pointer ptr = (TacType.Pointer) allocDst.type();
        assertTrue(ptr.pointee() instanceof TacType.Array,
                allocDst + " pointee is not Array: " + ptr.pointee());
        TacType.Array arr = (TacType.Array) ptr.pointee();
        assertEquals(50L, arr.length(),
                "bad() alloc should be char[50], got length=" + arr.length());

        // 2. R453 BufferSizeResolver: bound on data_2 (Assign of
        //    alloc_0) is 50 via the pointsToByName chain.
        BufferSizeResolver bs = BufferSizeResolver.forFunction(badFn);
        TacInstruction.Assign dataAssign = findAssignTo(badFn, "data");
        assertNotNull(dataAssign, "Assign to data_* not found in bad()");
        TacOperand.TacVar dataDst = (TacOperand.TacVar) dataAssign.target();
        Long bound = BufferSizeResolver.sizeOfPublicForDebug(dataDst, badFn);
        assertEquals(50L, bound == null ? -1L : bound.longValue(),
                "data_* dest bound should be 50 (the [N] from new char[50])");

        // 3. R453 OOB checker: strcat path fires on the bad case.
        //    The bad case is new char[50] + strcat(sourceOf99Chars).
        //    Pre-R453, size was UNKNOWN and the path didn't add;
        //    post-R453, the OOB checker's strcat branch sees
        //    bound=50, strlenBound=99, 99 >= 50, and adds a path.
        List<Finding> findings = runOutOfBounds(prog);
        int nOnBad = 0;
        for (Finding f : findings) {
            if (f.function() != null && f.function().name().equals("bad")) nOnBad++;
        }
        assertTrue(nOnBad >= 1,
                "R453 regression: expected OOB checker to fire on bad()'s strcat, "
                        + "got " + nOnBad + " findings on bad()");

        // 4. R453 goodG2B stays clean. new char[100] + strcat(99)
        //    is safe (100-byte dest, 99-char source).
        TacFunction goodFn = findFunction(prog, "goodG2B");
        assertNotNull(goodFn, "goodG2B() not found in IR");
        // bound on goodG2B's data_2 must be 100 (new char[100]).
        TacInstruction.Alloc goodAlloc = findAlloc(goodFn);
        assertNotNull(goodAlloc, goodFn.name() + " has no Alloc");
        TacOperand.TacVar goodDst = (TacOperand.TacVar) goodAlloc.target();
        assertTrue(goodDst.type() instanceof TacType.Pointer,
                goodDst + " type is not Pointer: " + goodDst.type());
        TacType.Pointer goodPtr = (TacType.Pointer) goodDst.type();
        assertTrue(goodPtr.pointee() instanceof TacType.Array,
                goodDst + " pointee is not Array: " + goodPtr.pointee());
        TacType.Array goodArr = (TacType.Array) goodPtr.pointee();
        assertEquals(100L, goodArr.length(),
                "goodG2B() alloc should be char[100], got length=" + goodArr.length());
        List<Finding> goodFindings = runOutOfBounds(prog);
        int nOnGood = 0;
        for (Finding f : goodFindings) {
            if (f.function() != null && f.function().name().equals("goodG2B")) nOnGood++;
        }
        assertEquals(0, nOnGood,
                "R453 FP regression: OOB checker should NOT fire on goodG2B's strcat, "
                        + "got " + nOnGood + " findings on goodG2B()");
    }

    // ── helpers ─────────────────────────────────────────────────

    private static TacFunction findFunction(TacProgram prog, String name) {
        for (TacFunction fn : prog.functions()) {
            if (fn.name().equals(name)) return fn;
        }
        return null;
    }

    private static TacInstruction.Alloc findAlloc(TacFunction fn) {
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloc a) return a;
            }
        }
        return null;
    }

    private static TacInstruction.Assign findAssignTo(TacFunction fn, String namePrefix) {
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar tv
                        && tv.name().startsWith(namePrefix)) {
                    return asg;
                }
            }
        }
        return null;
    }

    private static List<Finding> runOutOfBounds(TacProgram prog) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "r453");
        CheckerRegistry reg = DefaultCheckerRegistry.outOfBoundsOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(), new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }
}
