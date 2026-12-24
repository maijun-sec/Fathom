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

/**
 * R418: diagnostic for the CWE-78 _45 family
 * (static global variable cross-function). Should
 * be checked whether the R417 fix accidentally
 * fixes this, or if a separate fix is needed.
 */
public class R418Cwe78Variant45DiagnosticTest {

    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE78_OS_Command_Injection/s01/";

    @Test
    void investigate_45_variants() throws Exception {
        String[] sources = {"environment", "console", "file", "listen_socket", "connect_socket"};
        String[] sinks = {"w32_execvp", "w32_spawnlp", "w32_popen", "execl", "execv", "system", "popen", "spawnl", "spawnlp"};
        for (String source : sources) {
            for (String sink : sinks) {
                String filename = "CWE78_OS_Command_Injection__char_"
                        + source + "_" + sink + "_45.c";
                Path p = Path.of(ROOT + filename);
                if (!p.toFile().exists()) continue;
                String src = Files.readString(p);
                String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
                TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
                InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
                store.register(prog, p.toAbsolutePath().toString());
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
                System.out.println("R418 " + source + "_" + sink
                        + " _45: tp=" + tp + " fp=" + fp
                        + " (total=" + findings.size() + ")");
            }
        }
    }
}
