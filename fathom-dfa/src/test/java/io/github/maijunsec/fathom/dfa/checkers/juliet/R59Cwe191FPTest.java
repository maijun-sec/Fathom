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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.checkers.resource.UncheckedReturnChecker;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Test;

/**
 * R59: investigate why the R58b def chain / path-condition
 * fixes don't reduce Cwe191 FP. Load the actual
 * fscanf_multiply_01 goodG2B (literal -2 + if guard) and
 * dump the findings + IR.
 */
public class R59Cwe191FPTest {

    @Test
    public void dumpGoodG2B() throws IOException {
        Path src = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE191_Integer_Underflow/s01/CWE191_Integer_Underflow__char_fscanf_multiply_01.c");
        if (!Files.exists(src)) { System.out.println("missing"); return; }
        String code = Files.readString(src);
        // Load the whole file — the engine handles the multiple
        // functions (bad / goodG2B / goodB2G) and scores per function.
        // Use the standard JulietSupport header mechanism.
        String snippet = JulietSupport.withHeader(code, src.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        // Dump just goodG2B and goodB2G
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().equals("goodG2B") && !fn.name().equals("goodB2G")) continue;
            System.out.println("=== function " + fn.name() + " ===");
            for (var b : fn.blocks()) {
                System.out.println("--- block " + b.label() + " pred=" + b.predecessors() + " succ=" + b.successors() + " ---");
                for (var ins : b.instructions()) {
                    System.out.println("  " + ins);
                }
            }
        }
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        // Use the FULL checker registry (including IntegerOverflow)
        CheckerRegistry reg = CheckerRegistry.builder()
                .addInstance(new OutOfBoundsChecker())
                .addInstance(new IntegerOverflowChecker())
                .addInstance(new UncheckedReturnChecker())
                .build();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings ===");
        for (Finding f : reporter.findings()) {
            if (!f.function().name().equals("goodG2B") && !f.function().name().equals("goodB2G")) continue;
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
    }
}
