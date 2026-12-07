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
package org.fathom.dfa.checkers;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.fathom.dfa.analyze.AnalysisEngine;
import org.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.fathom.dfa.checkers.juliet.JulietSupport;
import org.fathom.dfa.solver.SymbolicInterpreter;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R448Cwe78Variant84CtorDtorIrDumpTest {

    @Test
    void dump_84_ctor_dtor() throws Exception {
        String root = "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                + "/C/testcases/CWE78_OS_Command_Injection/s01/";
        // Load the 84_bad.cpp (ctor + dtor impls) only — see the bodies
        String[] files = {
                "CWE78_OS_Command_Injection__char_connect_socket_execlp_84_bad.cpp"
        };
        TacProgram prog = null;
        for (String f : files) {
            Path p = Path.of(root + f);
            if (!p.toFile().exists()) {
                System.out.println("R448: file missing " + p);
                continue;
            }
            String src = Files.readString(p);
            String srcP = JulietSupport.withHeader(src, p.getFileName().toString());
            TacProgram pr = new TacBuilder().build(TacDemo.parse(srcP));
            if (prog == null) prog = pr;
        }
        if (prog == null) {
            System.out.println("R448: no prog");
            return;
        }
        for (TacFunction fn : prog.functions()) {
            System.out.println("=== FUNCTION " + fn.name()
                    + " enclosingClass=" + fn.enclosingClass() + " ===");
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
}
