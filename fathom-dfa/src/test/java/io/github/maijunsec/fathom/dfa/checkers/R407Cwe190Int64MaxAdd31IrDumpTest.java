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

public class R407Cwe190Int64MaxAdd31IrDumpTest {

    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE190_Integer_Overflow/s02/";

    @Test
    void dumpGoodB2G() throws Exception {
        Path p = Path.of(ROOT + "CWE190_Integer_Overflow__int64_t_max_add_31.c");
        String src = Files.readString(p);
        String srcForParse = JulietSupport.withHeader(src, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcForParse));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("goodB2G")) continue;
            System.out.println("FN: " + fn.name());
            int bIdx = 0;
            for (TacBasicBlock block : fn.blocks()) {
                System.out.println("BLOCK " + bIdx + " (label=" + block.label() + "):");
                bIdx++;
                for (TacInstruction ins : block.instructions()) {
                    System.out.println("  " + ins.getClass().getSimpleName() + " [" + ins.toString() + "]");
                }
                System.out.println("  preds: " + block.predecessors());
            }
        }
    }

    @Test
    void dumpFindingsB2G() throws Exception {
        Path p = Path.of(ROOT + "CWE190_Integer_Overflow__int64_t_max_add_31.c");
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
        System.out.println("=== goodB2G findings ===");
        for (Finding f : findings) {
            if (f.function() != null && f.function().name().contains("goodB2G")) {
                System.out.println("FN=" + f.function().name()
                        + " AT=" + (f.atInstruction() == null ? "null" : f.atInstruction().getClass().getSimpleName())
                        + " " + f.atInstruction()
                        + " MSG=" + f.message());
            }
        }
        System.out.println("Total: " + findings.size());
    }
}
