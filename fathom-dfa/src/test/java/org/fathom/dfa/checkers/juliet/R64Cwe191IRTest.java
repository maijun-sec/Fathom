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
package org.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import org.fathom.dfa.analyze.AnalysisEngine;
import org.fathom.dfa.analyze.CheckerRegistry;
import org.fathom.dfa.solver.SymbolicInterpreter;
import org.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Test;

/**
 * R64: dump the findings for int_listen_socket BAD function to
 * see which checkers fire.
 */
public class R64Cwe191IRTest {

    @Test
    public void dumpIntFgetsBad() throws IOException {
        Path src = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE191_Integer_Underflow/s02/CWE191_Integer_Underflow__int_fgets_multiply_01.c");
        if (!Files.exists(src)) { System.out.println("missing"); return; }
        String code = Files.readString(src);
        String snippet = JulietSupport.withHeader(code, src.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad") && !fn.name().contains("good")) continue;
            System.out.println("=== function " + fn.name() + " ===");
            for (var b : fn.blocks()) {
                for (var ins : b.instructions()) {
                    System.out.println("  " + ins);
                }
            }
        }
    }

    @Test
    public void dumpIntListenBadFindings() throws IOException {
        Path src = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE191_Integer_Underflow/s02/CWE191_Integer_Underflow__int_listen_socket_multiply_01.c");
        if (!Files.exists(src)) { System.out.println("missing"); return; }
        String code = Files.readString(src);
        String snippet = JulietSupport.withHeader(code, src.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        CheckerRegistry reg = CheckerRegistry.builder()
                .addInstance(new IntegerOverflowChecker())
                .build();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings (IntegerOverflow only) ===");
        for (Finding f : reporter.findings()) {
            if (!f.function().name().contains("bad")) continue;
            System.out.println("  " + f.function().name() + ": " + f.message());
        }
    }
}
