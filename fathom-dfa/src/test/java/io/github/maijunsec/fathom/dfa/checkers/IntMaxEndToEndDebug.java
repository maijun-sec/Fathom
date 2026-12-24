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
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import java.nio.file.Files;
import java.nio.file.Path;

public class IntMaxEndToEndDebug {
    @Test
    void runFullPipeline() throws Exception {
        // Use the int_max_add_01 baseline test
        Path p = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE190_Integer_Overflow\\s03\\CWE190_Integer_Overflow__int_max_add_01.c");
        String src = Files.readString(p);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        // Find bad function
        TacFunction bad = null;
        for (TacFunction fn : prog.functions()) {
            if (fn.name().endsWith("_bad") && !fn.name().contains("good")) {
                bad = fn;
                break;
            }
        }
        if (bad == null) { System.out.println("No bad!"); return; }
        System.out.println("=== bad fn: " + bad.name() + " ===");
        for (TacBasicBlock block : bad.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                System.out.println("  " + ins + " (" + ins.getClass().getSimpleName() + ")");
            }
        }
        // Now run analysis
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "src");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry registry = DefaultCheckerRegistry.integerOverflowOnly();
        GlobalCallGraphBuilder cgBuilder = new GlobalCallGraphBuilder(store);
        AnalysisEngine engine = new AnalysisEngine(store, registry, reporter,
                new SymbolicInterpreter(), cgBuilder.build());
        engine.run();
        System.out.println("=== FINDINGS ===");
        for (var f : reporter.findings()) {
            System.out.println("  " + f.kind() + " " + f.message() + "  in " + (f.function() == null ? "?" : f.function().name()));
        }
    }
}
