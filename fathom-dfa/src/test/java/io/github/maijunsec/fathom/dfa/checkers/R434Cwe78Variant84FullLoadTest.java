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
 * R434 (2026-08-09): re-investigate CWE-78 _84 (C++
 * class ctor/dtor) with BOTH the 84a.cpp (caller)
 * AND the 84_bad.cpp (ctor + dtor implementations)
 * loaded into the same analysis run. The R426
 * diagnostic only loaded 84a.cpp, which means the
 * ctor and dtor functions were never in the program
 * being analyzed — `new CWE78_..._bad(data)` was
 * just a Call to an unresolved callee, and
 * `delete badObject` had no body. With both files
 * loaded, the ctor has the recv() source and the
 * dtor has the sink; the question is whether the
 * R246 implicit-this field chain (or the R432
 * global-taint pre-scan) can carry the taint
 * from the ctor's recv through `this->data` to
 * the dtor's sink.
 */
public class R434Cwe78Variant84FullLoadTest {

    @Test
    void investigate_84_variants_full() throws Exception {
        String root = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE78_OS_Command_Injection/s01/";
        int total = 0, fired = 0;
        StringBuilder missed = new StringBuilder();
        for (String source : new String[]{"environment", "console", "file", "listen_socket", "connect_socket"}) {
            for (String sink : new String[]{"w32_execvp", "w32_spawnlp", "w32_popen", "execlp", "execl", "execv", "system", "popen", "spawnl", "spawnlp"}) {
                String[] files = {
                        "CWE78_OS_Command_Injection__char_" + source + "_" + sink + "_84a.cpp",
                        "CWE78_OS_Command_Injection__char_" + source + "_" + sink + "_84_bad.cpp"
                };
                Path pa = Path.of(root + files[0]);
                Path pb = Path.of(root + files[1]);
                if (!pa.toFile().exists() || !pb.toFile().exists()) continue;
                InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
                for (Path p : new Path[]{pa, pb}) {
                    String src = Files.readString(p);
                    String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
                    TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
                    store.register(prog, p.toAbsolutePath().toString());
                }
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
                    if (f.function() != null && f.function().name().contains("_bad")) tp++;
                }
                total++;
                if (tp > 0) fired++;
                else missed.append(source).append("_").append(sink).append(" ");
            }
        }
        System.out.println("R434 CWE-78 _84 (full load): fired=" + fired + "/" + total);
        System.out.println("R434 missed: " + missed);
    }
}
