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
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R417: diagnostic for the CWE-78 _65a family
 * (function pointer + cross-TU). The R397 doc
 * says the gate fails because the source is in
 * the caller (_65a_bad) but the forwardTaintReachesSource
 * assumes the source is in the callee.
 */
public class R417Cwe78Variant65aDiagnosticTest {

    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE78_OS_Command_Injection/s03/";

    @Test
    void investigate_65a_variants() throws Exception {
        String[] sources = {"environment", "console", "file"};
        String[] sinks = {"w32_execvp", "w32_spawnlp", "w32_popen"};
        for (String source : sources) {
            for (String sink : sinks) {
                String filename = "CWE78_OS_Command_Injection__char_"
                        + source + "_" + sink + "_65a.c";
                Path pa = Path.of(ROOT + filename);
                if (!pa.toFile().exists()) continue;
                String bFile = filename.replace("_65a.c", "_65b.c");
                Path pb = Path.of(ROOT + bFile);
                if (!pb.toFile().exists()) continue;
                String srcA = Files.readString(pa);
                String srcB = Files.readString(pb);
                String srcAp = JulietSupport.withHeader(srcA, pa.getFileName().toString());
                String srcBp = JulietSupport.withHeader(srcB, pb.getFileName().toString());
                TacProgram progA = new TacBuilder().build(TacDemo.parse(srcAp));
                TacProgram progB = new TacBuilder().build(TacDemo.parse(srcBp));
                InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
                store.register(progA, pa.toAbsolutePath().toString());
                store.register(progB, pb.toAbsolutePath().toString());
                GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
                FindingReporter reporter = new FindingReporter();
                AnalysisEngine engine = new AnalysisEngine(store,
                        DefaultCheckerRegistry.taintOnly(),
                        reporter, new SymbolicInterpreter(),
                        builder.build());
                engine.run();
                List<Finding> findings = reporter.findings();
                int tp = 0, fp = 0;
                for (Finding f : findings) {
                    if (f.function() != null && f.function().name().contains("_bad")) tp++;
                    if (f.function() != null && f.function().name().contains("good")) fp++;
                }
                System.out.println("R417 " + source + "_" + sink
                        + " _65ab: tp=" + tp + " fp=" + fp
                        + " (total=" + findings.size() + ")");
            }
        }
    }
}
