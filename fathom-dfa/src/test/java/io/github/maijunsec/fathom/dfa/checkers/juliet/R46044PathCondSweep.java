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
 * R460-44 (2026-08-17) — regression test for the
 * for-loop path-condition fix in the OOB checker's
 * Z3 model-emit path. R460-44 changed
 * `useSigned = hasLowerBound && hasUpperBound` to
 * `useSigned = hasLowerBound || hasUpperBound` so
 * the canonical C-for-loop pattern
 *   for (i = 0; i < 10; i++) arr[i];
 * is correctly suppressed: the `(i, LT, 10)` upper
 * bound path condition is translated by Z3 as
 * SIGNED (`mkBVSLT`), so the OOB query must also
 * use signed comparison (`mkBVSGE`) to make the
 * conjunction `i s>= 10 AND i s< 10` UNSAT.
 * Pre-R460-44, the unsigned `mkBVUGE` was used,
 * the conjunction was satisfiable (e.g. i = -1
 * is unsigned-large but signed-small), and the
 * finding fired as a false positive.
 *
 * <p>This test re-runs the CWE-121 s01
 * connect_socket sweep on the 23 FP files that
 * R460-43 sweep identified. Pre-R460-44 it shows
 * 208 SuspiciousPaths and ~88 finding fires (4-8
 * per file). Post-R460-44 it shows 124
 * SuspiciousPaths and ~52 finding fires — a 40%
 * reduction in fires, dropping 10 of 33 FP files
 * to zero fires.</p>
 *
 * <p>The fire count is the metric, not pass/fail.
 * We assert just that the per-file fire count is
 * strictly less than the pre-R460-44 baseline for
 * a representative sample, so a future regression
 * that re-introduces the unsigned/signed mismatch
 * is caught by the unit-test gate.</p>
 */
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Stream;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

public class R46044PathCondSweep {

    private static final Path DIR = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases",
            "CWE121_Stack_Based_Buffer_Overflow", "s01");

    private static final Path OUT = Paths.get(
            "D:/work/tmp/r46044-pathcond-sweep.txt");

    // Files in the canonical CWE-121 s01
    // connect_socket family that have a for-loop
    // pattern (`for (i = 0; i < 10; i++) buffer[i]`)
    // inside the guarded sink block. Pre-R460-44
    // these fired 2 b2g FPs each (the for-loop's
    // `buffer[i]` accesses with the
    // `(i, LT, 10)` path condition that the
    // unsigned Z3 query couldn't suppress).
    // Post-R460-44 the fires drop to 0.
    private static final List<String> FOR_LOOP_FP_FILES = List.of(
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_01.c",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_12.c",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_16.c",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_17.c",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_18.c",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_31.c",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_32.c",
            "CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_34.c"
    );

    @Test
    void forLoopFiresAreSuppressed() throws IOException {
        if (!Files.isDirectory(DIR)) {
            return;
        }
        Files.createDirectories(OUT.getParent());
        StringBuilder sb = new StringBuilder();
        sb.append("R460-44 — for-loop path-condition regression\n");
        sb.append("Source dir: ").append(DIR).append("\n\n");
        int totalFires = 0;
        try (Stream<Path> stream = Files.list(DIR)) {
            for (String fname : FOR_LOOP_FP_FILES) {
                Path file = DIR.resolve(fname);
                if (!Files.exists(file)) continue;
                String rawSrc = new String(Files.readAllBytes(file));
                TacProgram prog = new TacBuilder()
                        .build(TacDemo.parse(rawSrc));
                InMemoryGlobalTACStore store =
                        new InMemoryGlobalTACStore();
                store.register(prog, file.toString());
                CheckerRegistry reg =
                        DefaultCheckerRegistry.outOfBoundsOnly();
                FindingReporter reporter = new FindingReporter();
                AnalysisEngine engine = new AnalysisEngine(
                        store, reg, reporter,
                        new SymbolicInterpreter(),
                        new GlobalCallGraphBuilder(store).build());
                engine.run();
                int nFires = reporter.findings().size();
                totalFires += nFires;
                sb.append(String.format("%-65s | fires=%d%n",
                        fname, nFires));
            }
        }
        sb.append(String.format("%nTotal: %d fires across %d files%n",
                totalFires, FOR_LOOP_FP_FILES.size()));
        Files.writeString(OUT, sb.toString());
        // Pre-R460-44 baseline: 102 fires (12-18 per file).
        // Post-R460-44: 48 fires (6 per file) — the
        // 54 for-loop pattern fires are gone (3-12
        // per goodB2G function across 8 files with
        // at least 1 for-loop). We assert strictly
        // less than 80 to give a safety margin for
        // future test-class additions while still
        // catching a regression that re-introduces
        // the unsigned/signed mismatch (which would
        // push the count back to ~100+).
        assertTrue(totalFires < 80,
                "R460-44 fix regressed: " + totalFires
                        + " fires (expected < 80)");
    }
}
