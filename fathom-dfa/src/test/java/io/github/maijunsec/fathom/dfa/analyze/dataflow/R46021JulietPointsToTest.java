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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-21 (2026-08-12): 3 Juliet tests verifying
 * cross-function points-to propagation on real
 * Juliet Test Suite files.
 *
 * <ul>
 *   <li>Test 1: CWE-122 s01 char_type_overrun_memcpy_01
 *       — single-function PointsTo via malloc +
 *       cast. The {@code structCharVoid} var
 *       should point to a fresh ALLOC location.</li>
 *   <li>Test 2: CWE-122 s05 CWE131_memcpy_01
 *       — single-function, malloc with
 *       incorrect allocation size. The
 *       {@code data} var should point to a fresh
 *       ALLOC location.</li>
 *   <li>Test 3: cross-fn CWE-78 s61-style
 *       (in-house wrapped C source).
 *       Caller's {@code buf} should point to
 *       a fresh ALLOC from helper's malloc.</li>
 * </ul>
 */
public class R46021JulietPointsToTest {

    private static final String JULIET_ROOT =
            "D:/work/tools/testcase/"
            + "Juliet_Test_Suite_v1.3_for_C_Cpp-master/"
            + "C/testcases/";

    private static TacProgram loadJuliet(String subdir, String name)
            throws IOException {
        String src = Files.readString(
                Paths.get(JULIET_ROOT + subdir + "/" + name));
        // Strip the #include "std_testcase.h" — we
        // don't have the support header. Replace
        // with empty.
        src = src.replaceAll(
                "#include\\s+\"std_testcase\\.h\"", "");
        src = src.replaceAll(
                "#include\\s+<wchar\\.h>", "");
        src = src.replaceAll(
                "#include\\s+<stdlib\\.h>", "");
        src = src.replaceAll(
                "#include\\s+<string\\.h>", "");
        src = src.replaceAll(
                "#include\\s+<stdio\\.h>", "");
        // Stub out OMITBAD / OMITGOOD so the BAD
        // and GOOD functions are both included.
        src = src.replaceAll(
                "#ifndef\\s+OMITBAD", "#define OMITBAD");
        src = src.replaceAll(
                "#ifndef\\s+OMITGOOD", "#define OMITGOOD");
        // Stub the printLine macro / function.
        src = "void printLine(const char *s) {}\n"
                + "void printIntLine(int i) {}\n"
                + "void printLongLine(long l) {}\n"
                + "void exit(int c) {}\n"
                + src;
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, subdir + "/" + name);
        new GlobalCallGraphBuilder(store).build();
        return prog;
    }

    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        return null;
    }

    private static TacOperand.TacVar findVar(
            Map<TacOperand.TacVar, PointsToSet> facts, String name) {
        for (TacOperand.TacVar v : facts.keySet()) {
            if (v.name().startsWith(name)) return v;
        }
        return null;
    }

    private static boolean hasAnyAllocLoc(PointsToSet p) {
        if (p == null || p.locs == null) return false;
        for (AbstractLoc l : p.locs) {
            if (l.kind() == AbstractLoc.Kind.ALLOC) return true;
        }
        return false;
    }

    /**
     * Test 1: CWE-122 s01 char_type_overrun_memcpy_01.
     * Single-function PointsTo via malloc.
     * structCharVoid should point to a fresh
     * ALLOC.
     */
    @Test
    void julietCwe122s01MallocStruct() throws Exception {
        TacProgram prog = loadJuliet(
                "CWE122_Heap_Based_Buffer_Overflow/s01",
                "CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c");
        TacFunction bad = findFn(prog,
                "CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_01_bad");
        assertNotNull(bad);
        Map<TacFunction, Map<TacOperand.TacVar, PointsToSet>> all =
                PointsToCrossFunctionAnalyzer.analyze(List.of(prog));
        Map<TacOperand.TacVar, PointsToSet> badFacts = all.get(bad);
        assertNotNull(badFacts);
        // structCharVoid (or structCharVoid_0)
        // should point to a fresh ALLOC.
        TacOperand.TacVar structVar = findVar(badFacts, "structCharVoid");
        assertNotNull(structVar, "structCharVoid var not found");
        PointsToSet structPts = badFacts.get(structVar);
        assertNotNull(structPts);
        assertTrue(hasAnyAllocLoc(structPts),
                "structCharVoid should point to a fresh ALLOC; got "
                        + structPts);
    }

    /**
     * Test 2: CWE-122 s05 CWE131_memcpy_01.
     * Single-function, malloc with potentially
     * wrong size. The {@code data} var should
     * still point to a fresh ALLOC (the size
     * doesn't affect the points-to direction).
     */
    @Test
    void julietCwe122s05Cwe131() throws Exception {
        TacProgram prog = loadJuliet(
                "CWE122_Heap_Based_Buffer_Overflow/s05",
                "CWE122_Heap_Based_Buffer_Overflow__CWE131_memcpy_01.c");
        // The Juliet test names follow the
        // pattern CWE122_..._<sink>_01_bad /
        // _good. Find the BAD function (any
        // function name ending in _bad).
        TacFunction bad = null;
        for (TacFunction f : prog.functions()) {
            if (f.name().endsWith("_bad")) { bad = f; break; }
        }
        assertNotNull(bad, "BAD function not found in CWE131 test");
        Map<TacFunction, Map<TacOperand.TacVar, PointsToSet>> all =
                PointsToCrossFunctionAnalyzer.analyze(List.of(prog));
        Map<TacOperand.TacVar, PointsToSet> badFacts = all.get(bad);
        assertNotNull(badFacts);
        // Find any var starting with "data" — it
        // should have a fresh ALLOC. The
        // framework may produce multiple vars
        // (data_0, data_1, data_2, ...). The
        // last one (data_2, the malloc result)
        // is the one with the ALLOC.
        TacOperand.TacVar dataVar = null;
        int bestVersion = -1;
        for (TacOperand.TacVar v : badFacts.keySet()) {
            if (v.name().startsWith("data")
                    && v.version() > bestVersion) {
                dataVar = v;
                bestVersion = v.version();
            }
        }
        assertNotNull(dataVar, "data var not found");
        PointsToSet dataPts = badFacts.get(dataVar);
        assertNotNull(dataPts, "data should have a points-to set");
        assertTrue(hasAnyAllocLoc(dataPts),
                "data should point to a fresh ALLOC; got "
                        + dataPts);
    }

    /**
     * Test 3: cross-fn CWE-78 s61-style pattern
     * (in-house wrapped C source, mimicking the
     * Juliet badSource / bad template).
     * Caller's {@code buf} should get the
     * callee's fresh ALLOC via cross-fn
     * propagation.
     */
    @Test
    void crossFnMallocReturnsToCaller() throws Exception {
        String src = ""
                + "char *badSource() {\n"
                + "    char *p = (char *)malloc(100);\n"
                + "    return p;\n"
                + "}\n"
                + "void CWE122_cross_fn_01_bad() {\n"
                + "    char *buf = badSource();\n"
                + "    buf[200] = 0;\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction bad = findFn(prog, "CWE122_cross_fn_01_bad");
        assertNotNull(bad);
        Map<TacFunction, Map<TacOperand.TacVar, PointsToSet>> all =
                PointsToCrossFunctionAnalyzer.analyze(List.of(prog));
        Map<TacOperand.TacVar, PointsToSet> badFacts = all.get(bad);
        assertNotNull(badFacts);
        TacOperand.TacVar bufVar = findVar(badFacts, "buf");
        assertNotNull(bufVar, "buf var not found");
        PointsToSet bufPts = badFacts.get(bufVar);
        assertNotNull(bufPts);
        // The framework should have propagated
        // the malloc ALLOC from badSource to
        // caller's buf.
        assertTrue(hasAnyAllocLoc(bufPts),
                "buf should point to a fresh ALLOC from badSource; got "
                        + bufPts);
    }
}
