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
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R451CppDestCatDiagTest {
    @Test
    void diag() throws Exception {
        String root = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE122_Heap_Based_Buffer_Overflow/s05/";
        String f = "CWE122_Heap_Based_Buffer_Overflow__cpp_dest_char_cat_01.cpp";
        String src = Files.readString(Path.of(root + f));
        String srcP = JulietSupport.withHeader(src, f);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcP));
        System.out.println("R451 diag: total functions = " + prog.functions().size());
        for (TacFunction fn : prog.functions()) {
            System.out.println("  fn=" + fn.name());
        }
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, Path.of(root + f).toAbsolutePath().toString());
        GlobalCallGraphBuilder builder = new GlobalCallGraphBuilder(store);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.outOfBoundsOnly(), reporter,
                new SymbolicInterpreter(), builder.build());
        engine.run();
        List<Finding> findings = reporter.findings();
        System.out.println("R451 diag: total findings = " + findings.size());
        for (Finding fnd : findings) {
            System.out.println("    fn=" + (fnd.function() == null ? "<null>" : fnd.function().name())
                    + " rule=" + fnd.ruleId() + " msg="
                    + (fnd.message() == null ? "<null>" : fnd.message().substring(0, Math.min(100, fnd.message().length()))));
        }
    }
}
