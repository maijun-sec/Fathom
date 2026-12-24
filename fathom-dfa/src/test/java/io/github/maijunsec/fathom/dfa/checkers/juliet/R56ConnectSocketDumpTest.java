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

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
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
 * R56: dump the IR for the actual Juliet CWE121
 * CWE129_connect_socket_01 goodB2G function to
 * understand why the simplified test (R55b) works
 * but the real one doesn't.
 *
 * <p>The simplified test (just data = atoi + guard)
 * has 0 FP. The real test (with do-while + multiple
 * syscalls) still has 6 FPs per goodB2G function.
 * The do-while with break and the if-guard might
 * produce a different CFG shape.</p>
 */
public class R56ConnectSocketDumpTest {

    // GoodB2G from CWE121_Stack_Based_Buffer_Overflow__CWE129_connect_socket_01.c
    private static final String C_GOOD_B2G = ""
        + "void CWE121_goodB2G() {\n"
        + "    int data;\n"
        + "    data = -1;\n"
        + "    {\n"
        + "        int connectSocket;\n"
        + "        int recvResult;\n"
        + "        struct sockaddr_in service;\n"
        + "        char inputBuffer[14];\n"
        + "        do {\n"
        + "            connectSocket = socket(2, 1, 6);\n"
        + "            if (connectSocket == -1) break;\n"
        + "            memset(&service, 0, 16);\n"
        + "            service.sin_family = 2;\n"
        + "            if (connect(connectSocket, 0, 16) == -1) break;\n"
        + "            recvResult = recv(connectSocket, inputBuffer, 13, 0);\n"
        + "            if (recvResult == -1 || recvResult == 0) break;\n"
        + "            inputBuffer[recvResult] = 0;\n"
        + "            data = atoi(inputBuffer);\n"
        + "        } while (0);\n"
        + "    }\n"
        + "    {\n"
        + "        int buffer[10] = { 0 };\n"
        + "        if (data >= 0 && data < 10) {\n"
        + "            buffer[data] = 1;\n"
        + "        }\n"
        + "    }\n"
        + "}\n";

    @Test
    public void dumpGoodB2GCfg() throws IOException {
        run("goodB2G", C_GOOD_B2G);
    }

    private void run(String label, String src) throws IOException {
        String fullSrc = JulietSupport.withHeader(src, "CWE121_test_" + label + ".c");
        TacProgram prog = new TacBuilder().build(TacDemo.parse(fullSrc));
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("CWE121")) continue;
            System.out.println("=== function " + fn.name() + " blockCount=" + fn.blockCount() + " ===");
            for (var b : fn.blocks()) {
                System.out.println("--- block " + b.label() + " pred=" + b.predecessors() + " succ=" + b.successors() + " ---");
                for (var ins : b.instructions()) {
                    System.out.println("  " + ins);
                }
            }
        }
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        CheckerRegistry reg = DefaultCheckerRegistry.outOfBoundsOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings for " + label + ": " + reporter.findings().size());
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f);
        }
    }
}
