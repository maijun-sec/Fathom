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
package io.github.maijunsec.fathom.dfa.checkers;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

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

/**
 * R415: find which CWE-190 unsigned_int_*_add_* variants
 * regress in R407. R407's noGuardBetweenDefAndUse costs
 * CWE-190 -18 TP; the regression must be in one of the
 * source families (max, fscanf, rand) — likely fscanf or
 * rand which have Branch guards around fscanf/rand() calls.
 *
 * <p>Iterate all 3 source types in s05.</p>
 */
public class R415Cwe190AllUnsignedInvestigationTest {

    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE190_Integer_Overflow/s05/";

    private boolean runJulietCaseSingle(String root, String filename) throws Exception {
        Path p = Path.of(root + filename);
        String src = Files.readString(p);
        String srcForParse = JulietSupport.withHeader(src, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcForParse));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = p.toAbsolutePath().toString();
        store.register(prog, tuKey);
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.integerOverflowOnly(),
                reporter, new SymbolicInterpreter(),
                builder.build());
        engine.run();
        List<Finding> findings = reporter.findings();
        return findings.stream().anyMatch(f ->
                f.function() != null && (f.function().name().contains("_bad")
                        || f.function().name().contains("badSink")));
    }

    @Test
    void investigateAllUnsignedFamilies() throws Exception {
        String[] sources = {"max", "fscanf", "rand"};
        for (String source : sources) {
            String[] variants = {
                "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
                "11", "12", "13", "14", "15", "16", "17", "18",
                "21", "31", "32", "34", "41", "42", "44", "45"
            };
            Set<String> missed = new HashSet<>();
            Set<String> fired = new HashSet<>();
            for (String v : variants) {
                String filename = "CWE190_Integer_Overflow__unsigned_int_" + source
                        + "_add_" + v + ".c";
                Path p = Path.of(ROOT + filename);
                if (!p.toFile().exists()) continue;
                boolean hit = runJulietCaseSingle(ROOT, filename);
                if (hit) fired.add(v); else missed.add(v);
            }
            System.out.println("R415 unsigned_int_" + source + " fired: " + fired);
            System.out.println("R415 unsigned_int_" + source + " missed: " + missed);
            System.out.println("R415 unsigned_int_" + source
                    + " fired=" + fired.size() + ", missed=" + missed.size());
        }
    }
}
