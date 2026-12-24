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
 * R460-43 (2026-08-17) — sweep the CWE-121 s01
 * connect_socket Juliet files to measure the
 * current FP rate of the OOB checker on the
 * do-while + multiple syscalls pattern.
 *
 * Background: R56 (2026-08-02) confirmed that
 * the simplified `data = atoi + guard` test
 * has 0 FP, but the real Juliet CWE121
 * CWE129 connect_socket pattern (which has a
 * do-while + recv + connect + socket +
 * memset chain before the guard) still
 * produces 2 FPs per goodB2G function. The
 * user priority #1 is "do-while + multi-syscall IR
 * adaptation (connect_socket-class FPs are not fully
 * clean yet)".
 *
 * This sweep measures the actual FP rate
 * across all 86 connect_socket CWE-121 s01
 * files, per family (bad / goodG2B / goodB2G
 * / good). Output is a report file — the
 * fires count is the metric, not pass/fail.
 *
 * Run: mvn test -pl fathom-dfa
 *        -Dtest="R46043ConnectSocketSweep"
 * Output: D:/work/tmp/r46043-connect-socket.txt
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
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

public class R46043ConnectSocketSweep {

    private static final Path DIR = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases",
            "CWE121_Stack_Based_Buffer_Overflow", "s01");

    private static final Path OUT = Paths.get(
            "D:/work/tmp/r46043-connect-socket.txt");

    @Test
    void sweepConnectSocket() throws IOException {
        if (!Files.isDirectory(DIR)) {
            return;
        }
        CheckerRegistry reg = DefaultCheckerRegistry.outOfBoundsOnly();
        StringBuilder sb = new StringBuilder();
        sb.append("R460-43 — CWE-121 s01 connect_socket sweep\n");
        sb.append("Source dir: ").append(DIR).append('\n');
        int totalBad = 0, totalBadFired = 0;
        int totalGoodG2B = 0, totalGoodG2BFired = 0;
        int totalGoodB2G = 0, totalGoodB2GFired = 0;
        int totalGood = 0, totalGoodFired = 0;
        int totalFiles = 0;
        try (Stream<Path> stream = Files.list(DIR)) {
            List<Path> files = stream
                    .filter(p -> p.getFileName().toString()
                            .contains("connect_socket"))
                    .filter(p -> p.toString().endsWith(".c"))
                    .sorted()
                    .toList();
            sb.append("Files: ").append(files.size()).append("\n\n");
            sb.append(String.format("%-50s | %-6s | %-6s%n",
                    "File", "Family", "Fires"));
            sb.append("--------------------------------------------------"
                    + "---------|--------|--------\n");
            for (Path file : files) {
                totalFiles++;
                String rawSrc = new String(Files.readAllBytes(file));
                // Split into per-function chunks by
                // the function names Juliet uses:
                //   CWE121_bad, CWE121_goodG2B,
                //   CWE121_goodB2G, CWE121_good.
                // The simplest approach: just run
                // the whole program (the test
                // functions don't call each other
                // except via helpers like
                // CWE121_foo_sink / source).
                TacProgram prog;
                try {
                    prog = new TacBuilder()
                            .build(TacDemo.parse(rawSrc));
                } catch (Exception e) {
                    sb.append(String.format("%-50s | %-6s | %d (parse)%n",
                            file.getFileName(), "?", -1));
                    continue;
                }
                InMemoryGlobalTACStore store =
                        new InMemoryGlobalTACStore();
                store.register(prog, file.toString());
                FindingReporter reporter = new FindingReporter();
                AnalysisEngine engine = new AnalysisEngine(
                        store, reg, reporter,
                        new SymbolicInterpreter(),
                        new GlobalCallGraphBuilder(store).build());
                engine.run();
                // Walk the findings; bucket by
                // function name. Use the
                // function's `name()` accessor
                // (the location may not be set
                // for OOB array-access findings).
                int badFires = 0, g2bFires = 0,
                        b2gFires = 0, goodFires = 0;
                for (Finding f : reporter.findings()) {
                    String fname = (f.function() != null
                            && f.function().name() != null)
                            ? f.function().name() : "";
                    if (fname.contains("_bad")
                            && !fname.contains("good")) {
                        badFires++;
                    } else if (fname.equals("goodG2B")) {
                        g2bFires++;
                    } else if (fname.equals("goodB2G")) {
                        b2gFires++;
                    } else if (fname.endsWith("_good")
                            || fname.equals("goodG2B")
                            || fname.equals("goodB2G")) {
                        goodFires++;
                    }
                }
                totalBad += countFn(prog, "CWE121_bad");
                totalBadFired += (badFires > 0 ? 1 : 0);
                totalGoodG2B += countFn(prog, "CWE121_goodG2B");
                totalGoodG2BFired += (g2bFires > 0 ? 1 : 0);
                totalGoodB2G += countFn(prog, "CWE121_goodB2G");
                totalGoodB2GFired += (b2gFires > 0 ? 1 : 0);
                totalGood += countFn(prog, "CWE121_good");
                totalGoodFired += (goodFires > 0 ? 1 : 0);
                if (badFires > 0 || g2bFires > 0
                        || b2gFires > 0 || goodFires > 0) {
                    sb.append(String.format(
                            "%-50s | bad=%d g2b=%d b2g=%d good=%d%n",
                            file.getFileName(),
                            badFires, g2bFires,
                            b2gFires, goodFires));
                }
            }
        }
        sb.append('\n');
        sb.append("Functions total: ").append(totalBad)
                .append(" bad + ").append(totalGoodG2B)
                .append(" goodG2B + ").append(totalGoodB2G)
                .append(" goodB2G + ").append(totalGood)
                .append(" good\n");
        sb.append("Files fired (at least one fire):\n");
        sb.append("  bad: ").append(totalBadFired).append(" / ")
                .append(totalBad).append('\n');
        sb.append("  goodG2B: ").append(totalGoodG2BFired)
                .append(" / ").append(totalGoodG2B).append('\n');
        sb.append("  goodB2G: ").append(totalGoodB2GFired)
                .append(" / ").append(totalGoodB2G).append('\n');
        sb.append("  good: ").append(totalGoodFired)
                .append(" / ").append(totalGood).append('\n');
        sb.append("TP (bad fired): ")
                .append(totalBadFired).append('\n');
        sb.append("FP (goodG2B + goodB2G + good fired): ")
                .append(totalGoodG2BFired + totalGoodB2GFired
                        + totalGoodFired).append('\n');
        Files.createDirectories(OUT.getParent());
        Files.writeString(OUT, sb.toString());
        System.out.println(sb);
        // Sanity: at least 1 file processed.
        assertTrue(totalFiles > 0,
                "no files processed — Juliet root missing?");
    }

    private static int countFn(TacProgram prog, String family) {
        int n = 0;
        for (TacFunction fn : prog.functions()) {
            String name = fn.name() == null ? "" : fn.name();
            switch (family) {
                case "bad":
                    if (name.contains("_bad") && !name.contains("good")) n++;
                    break;
                case "goodG2B":
                    if (name.equals("goodG2B")) n++;
                    break;
                case "goodB2G":
                    if (name.equals("goodB2G")) n++;
                    break;
                case "good":
                    if (name.endsWith("_good")
                            || name.equals("goodG2B")
                            || name.equals("goodB2G")) n++;
                    break;
                default:
                    break;
            }
        }
        return n;
    }
}
