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
 * R418: iterate ALL _65ab / _66ab / _67ab / _68ab
 * variants across the CWE-78 corpus. The hypothesis:
 * R417 (in-function-source short-circuit) should
 * fix the 100-FN-per-family regression.
 */
public class R418Cwe78AllFuncPtrDiagnosticTest {

    private static final String[] SUBS =
            {"s01", "s02", "s03", "s04", "s05", "s06", "s07", "s08", "s09"};

    private static final String[] SOURCES =
            {"environment", "console", "file", "listen_socket", "connect_socket"};

    private static final String[] SINKS = {
            "w32_execvp", "w32_spawnlp", "w32_popen", "execl",
            "execv", "system", "popen", "spawnl", "spawnlp"
    };

    private int runJulietCase(String root, String a, String b) throws Exception {
        Path pa = Path.of(root + a);
        Path pb = Path.of(root + b);
        if (!pa.toFile().exists() || !pb.toFile().exists()) return 0;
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
        int tp = 0;
        for (Finding f : findings) {
            if (f.function() != null
                    && (f.function().name().contains("_bad")
                            || f.function().name().contains("badSink"))) {
                tp++;
            }
        }
        return tp;
    }

    @Test
    void investigateAllFuncPtr() throws Exception {
        String root = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE78_OS_Command_Injection/";
        int total = 0, fired = 0;
        StringBuilder missed = new StringBuilder();
        for (String sub : SUBS) {
            for (String source : SOURCES) {
                for (String sink : SINKS) {
                    for (String variant : new String[]{"65", "66", "67", "68"}) {
                        String a = "CWE78_OS_Command_Injection__char_"
                                + source + "_" + sink + "_" + variant + "a.c";
                        String b = a.replace("a.c", "b.c");
                        int tp = runJulietCase(root + sub + "/", a, b);
                        total++;
                        if (tp > 0) fired++;
                        else missed.append(sub).append("/").append(source)
                                .append("_").append(sink).append("_").append(variant)
                                .append(" ");
                    }
                }
            }
        }
        System.out.println("R418 CWE-78 _65-68: fired=" + fired + "/" + total);
        System.out.println("R418 missed: " + missed);
    }
}
