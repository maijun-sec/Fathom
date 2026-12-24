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

import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.*;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import java.nio.file.Files;
import java.nio.file.Path;

public class Cwe457Debug {
    @Test
    void check() throws Exception {
        // Baseline Juliet CWE-457 test
        Path pth = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE457_Use_of_Uninitialized_Variable\\s01\\CWE457_Use_of_Uninitialized_Variable__char_pointer_01.c");
        if (!Files.exists(pth)) { System.out.println("File not found"); return; }
        String src = Files.readString(pth);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            if (fn.name().endsWith("_bad") && !fn.name().contains("good")) {
                System.out.println("--- " + fn.name() + " ---");
                System.out.println("  parameters:");
                for (TacOperand.TacVar p : fn.parameters()) {
                    System.out.println("    " + p.name() + " : " + p.type() + "  (type class: " + (p.type() == null ? "null" : p.type().getClass().getSimpleName()) + ")");
                }
                int n = 0;
                for (TacBasicBlock block : fn.blocks()) {
                    for (TacInstruction ins : block.instructions()) {
                        n++;
                        System.out.println("  " + ins + "  (" + ins.getClass().getSimpleName() + ")");
                        if (ins instanceof TacInstruction.Call c) {
                            for (TacOperand a : c.arguments()) {
                                if (a instanceof TacOperand.TacVar tv) {
                                    System.out.println("    arg " + tv + " type=" + tv.type() + " (class=" + (tv.type() == null ? "null" : tv.type().getClass().getSimpleName()) + ")");
                                }
                            }
                        }
                    }
                }
                System.out.println("  total: " + n);
            }
        }
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "src");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.uninitReadOnly(),
                reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings ===");
        for (var f : reporter.findings()) {
            System.out.println("  " + f.kind() + " in " + (f.function() == null ? "?" : f.function().name()));
        }
    }
}
