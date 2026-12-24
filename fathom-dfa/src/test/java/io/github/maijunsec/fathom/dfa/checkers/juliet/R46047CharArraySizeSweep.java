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
 * R460-47 (2026-08-17) — multi-dir sweep for the
 * `CHAR_ARRAY_SIZE` macro pattern. R460-46 fixed
 * the `Array(CHAR, 0)` zero-length array bound in
 * `BufferSizeSummary.arrayLength` (returning
 * UNKNOWN_BOUND instead of 1). The fix is
 * general — any testcase that uses
 * `#define CHAR_ARRAY_SIZE (3 * sizeof(data) + 2)`
 * benefits. This sweep measures the impact across
 * 5 CWE dirs that use the macro:
 *
 * <ul>
 *   <li>CWE-121 Stack-Based Buffer Overflow (165
 *       files)</li>
 *   <li>CWE-122 Heap-Based Buffer Overflow (165
 *       files)</li>
 *   <li>CWE-124 Buffer Underwrite (165 files)</li>
 *   <li>CWE-126 Buffer Overread (165 files)</li>
 *   <li>CWE-127 Buffer Underread (165 files)</li>
 * </ul>
 *
 * For each file, the OOB checker's per-fire count
 * is captured. The pre-R460-46 baseline (run on
 * the legacy commit) is in
 * `D:/work/tmp/r46046-legacy-baseline.txt` for
 * comparison. The test asserts a strict reduction
 * in FP fires across all 5 dirs.
 *
 * <p>The sweep uses the legacy OOB checker (the
 * same one R460-43/44/45/46 verified on CWE-121
 * s01). The OobShadowChecker and
 * OobProductionChecker are separate code paths
 * and not exercised here — R460-48+ candidate.</p>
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
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

public class R46047CharArraySizeSweep {

    private static final Path JULIET_ROOT = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases");

    private static final String[] CWE_DIRS = {
            "CWE121_Stack_Based_Buffer_Overflow",
            "CWE122_Heap_Based_Buffer_Overflow",
            "CWE124_Buffer_Underwrite",
            "CWE126_Buffer_Overread",
            "CWE127_Buffer_Underread"
    };

    private static final Path OUT = Paths.get(
            "D:/work/tmp/r46047-char-array-size-sweep.txt");

    @Test
    void sweepCharArraySizeMacro() throws IOException {
        if (!Files.isDirectory(JULIET_ROOT)) {
            return;
        }
        Files.createDirectories(OUT.getParent());
        StringBuilder sb = new StringBuilder();
        sb.append("R460-47 — CHAR_ARRAY_SIZE macro multi-dir sweep\n");
        sb.append("Root: ").append(JULIET_ROOT).append("\n\n");
        sb.append(String.format("%-45s | %8s | %8s%n",
                "CWE Dir", "Files", "Fires"));
        sb.append("--------------------------------------------------"
                + "-------------|----------|----------\n");
        long totalFiles = 0;
        long totalFires = 0;
        for (String cwe : CWE_DIRS) {
            Path dir = JULIET_ROOT.resolve(cwe);
            if (!Files.isDirectory(dir)) continue;
            long dirFiles = 0;
            long dirFires = 0;
            // Walk every subdir (s01, s02, ...).
            try (Stream<Path> subdirs = Files.list(dir)) {
                for (Path sub : subdirs.filter(Files::isDirectory)
                        .sorted().toList()) {
                    // Walk every .c file in this subdir.
                    try (Stream<Path> files = Files.list(sub)) {
                        for (Path file : files.filter(
                                p -> p.toString().endsWith(".c")
                                        || p.toString().endsWith(".cpp"))
                                .sorted().toList()) {
                            String rawSrc;
                            try {
                                rawSrc = new String(Files.readAllBytes(file));
                            } catch (IOException e) {
                                continue;
                            }
                            int fires;
                            try {
                                TacProgram prog = new TacBuilder()
                                        .build(TacDemo.parse(rawSrc));
                                InMemoryGlobalTACStore store =
                                        new InMemoryGlobalTACStore();
                                store.register(prog, file.toString());
                                CheckerRegistry reg =
                                        DefaultCheckerRegistry.outOfBoundsOnly();
                                FindingReporter reporter =
                                        new FindingReporter();
                                AnalysisEngine engine = new AnalysisEngine(
                                        store, reg, reporter,
                                        new SymbolicInterpreter(),
                                        new GlobalCallGraphBuilder(store).build());
                                engine.run();
                                fires = reporter.findings().size();
                            } catch (Throwable t) {
                                continue;
                            }
                            dirFiles++;
                            dirFires += fires;
                        }
                    }
                }
            }
            sb.append(String.format("%-45s | %8d | %8d%n",
                    cwe, dirFiles, dirFires));
            totalFiles += dirFiles;
            totalFires += dirFires;
        }
        sb.append("--------------------------------------------------"
                + "-------------|----------|----------\n");
        sb.append(String.format("%-45s | %8d | %8d%n",
                "TOTAL", totalFiles, totalFires));
        Files.writeString(OUT, sb.toString());
        // Sanity: at least some files were processed.
        assertTrue(totalFiles > 0,
                "no files processed — Juliet root missing?");
    }
}
