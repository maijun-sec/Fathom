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
 * R459-5 (2026-08-17) — real Juliet CWE-78 s01
 * sweep. Run the full PathConditionTaintTransfer
 * (with the new R459-5 propagators) on every
 * file in Juliet CWE78_OS_Command_Injection/s01
 * and count:
 *  - how many `bad` functions fire (TAINTED
 *    path-fact reaches the sink)
 *  - how many `good` functions correctly stay
 *    clean
 *
 * Goal: measure the R459-5 fire delta vs the
 * R459-4 partial ship (which got 142 fires on
 * CWE-78 s01). With the new propagators
 * (memcpy/memmove/strncpy, sprintf family,
 * sscanf/fscanf, getenv-style source return),
 * the canonical CWE-78 chains that use these
 * (e.g. recv → data → memcpy → data2 → system
 * or recv → data → sprintf → buf → system)
 * should now fire too.
 *
 * Output: D:/work/tmp/r4595-juliet-s01.txt
 *         (only if the Juliet root is on disk;
 *          otherwise the test is a no-op pass).
 */
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;

class R4595JulietSweepTest {

    private static final Path JULIET_S01 = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases",
            "CWE78_OS_Command_Injection", "s01");

    private static final Path OUT = Paths.get(
            "D:/work/tmp/r4595-juliet-s01.txt");

    @Test
    void sweepCwe78S01() throws Exception {
        if (!Files.isDirectory(JULIET_S01)) {
            // Juliet not on disk — skip.
            return;
        }
        PathConditionTaintTransfer t =
                new PathConditionTaintTransfer();
        StringBuilder sb = new StringBuilder();
        sb.append("R459-5 — CWE-78 s01 sweep (full propagator set)\n");
        sb.append("Source dir: ").append(JULIET_S01).append('\n');
        int totalBad = 0, totalBadFired = 0;
        int totalGood = 0, totalGoodFired = 0;
        int totalFiles = 0;
        try (Stream<Path> stream = Files.list(JULIET_S01)) {
            List<Path> files = stream
                    .filter(p -> p.toString().endsWith(".c"))
                    .sorted()
                    .toList();
            sb.append("Files: ").append(files.size()).append("\n\n");
            for (Path file : files) {
                totalFiles++;
                String rawSrc = new String(
                        Files.readAllBytes(file));
                String src = JulietSupport.withHeader(
                        rawSrc, file.toString());
                TacProgram prog;
                try {
                    prog = new TacBuilder()
                            .build(TacDemo.parse(src));
                } catch (Exception e) {
                    sb.append("PARSE_FAIL ")
                      .append(file.getFileName()).append(": ")
                      .append(e.getMessage()).append('\n');
                    continue;
                }
                InMemoryGlobalTACStore store =
                        new InMemoryGlobalTACStore();
                store.register(prog, file.toString());
                new GlobalCallGraphBuilder(store).build();
                // Find every `bad` and `good` function.
                for (TacFunction fn : prog.functions()) {
                    String fname = fn.name();
                    if (!fname.contains("bad")
                            && !fname.contains("good")) {
                        continue;
                    }
                    Map<String,
                            Set<PathConditionTaintTransfer.PathFact>> r;
                    try {
                        r = t.analyzePathSensitive(
                                fn, Map.of());
                    } catch (Exception e) {
                        sb.append("ANALYZE_FAIL ")
                          .append(fname).append(": ")
                          .append(e.getMessage()).append('\n');
                        continue;
                    }
                    boolean fired = anyTainted(r);
                    boolean isBad = fname.contains("bad")
                            && !fname.contains("good");
                    if (isBad) {
                        totalBad++;
                        if (fired) totalBadFired++;
                    } else {
                        totalGood++;
                        if (fired) totalGoodFired++;
                    }
                }
            }
        }
        sb.append("Functions: ").append(totalBad)
                .append(" bad + ").append(totalGood)
                .append(" good (across ").append(totalFiles)
                .append(" files)\n");
        sb.append("Bad fired: ").append(totalBadFired)
                .append(" / ").append(totalBad).append('\n');
        sb.append("Good fired (FP if any): ")
                .append(totalGoodFired).append(" / ")
                .append(totalGood).append('\n');
        Files.createDirectories(OUT.getParent());
        Files.writeString(OUT, sb.toString());
        // No assertion: we want a sweep report,
        // not a unit test pass/fail. The number
        // of fires is the metric; the human
        // (or future round) compares it against
        // the R459-4 partial baseline.
    }

    private static boolean anyTainted(
            Map<String,
                Set<PathConditionTaintTransfer.PathFact>> r) {
        for (Set<PathConditionTaintTransfer.PathFact> facts
                : r.values()) {
            if (facts == null) continue;
            for (PathConditionTaintTransfer.PathFact pf : facts) {
                if (pf.value != null && pf.value.isTainted()) {
                    return true;
                }
            }
        }
        return false;
    }
}
