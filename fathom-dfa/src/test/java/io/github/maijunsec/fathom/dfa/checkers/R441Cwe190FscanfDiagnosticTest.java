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
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R441Cwe190FscanfDiagnosticTest {

    @Test
    void fscanf_01_vs_02() throws Exception {
        String root = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE190_Integer_Overflow/s05/";
        // 01 fires (baseline), 02 misses (if(1) if(1) wrap)
        for (String v : new String[]{"01", "02", "05", "12"}) {
            String f = "CWE190_Integer_Overflow__unsigned_int_fscanf_add_" + v + ".c";
            Path p = Path.of(root + f);
            if (!p.toFile().exists()) {
                System.out.println("R441 " + v + ": file missing");
                continue;
            }
            String src = Files.readString(p);
            String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
            TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
            // First, dump the bad function IR
            for (TacFunction fn : prog.functions()) {
                if (fn.name().contains("_bad")) {
                    System.out.println("=== VARIANT " + v + " FUNCTION " + fn.name() + " ===");
                    for (TacBasicBlock block : fn.blocks()) {
                        System.out.println("  BLOCK " + block.label() + ":");
                        int i = 0;
                        for (TacInstruction ins : block.instructions()) {
                            System.out.println("    [" + i + "] " + ins);
                            i++;
                        }
                    }
                }
            }
            // Now run the analysis
            InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
            store.register(prog, p.toAbsolutePath().toString());
            GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
            FindingReporter reporter = new FindingReporter();
            AnalysisEngine engine = new AnalysisEngine(store,
                    DefaultCheckerRegistry.integerOverflowOnly(),
                    reporter, new SymbolicInterpreter(),
                    builder.build());
            engine.run();
            List<Finding> findings = reporter.findings();
            // R441 debug: print first finding's details
            for (Finding f2 : findings) {
                System.out.println("R441 variant " + v + " finding: " + f2);
            }
            int tp = 0;
            for (Finding f2 : findings) {
                if (f2.function() != null && f2.function().name().contains("_bad")) tp++;
            }
            System.out.println("R441 variant " + v + ": tp=" + tp + " (total=" + findings.size() + ")");
        }
    }
}
