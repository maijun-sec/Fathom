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
/*
 * R460-43 (2026-08-17) — diagnostic: print the
 * path conditions collected for the goodB2G
 * function in CWE-121 CWE129 connect_socket_01.
 * Goal: figure out why the OOB checker's
 * `isProvablyInBounds(pathConditions)` is NOT
 * dropping the FP findings.
 *
 * Per R56: the goodB2G IR is
 *   do { socket(); connect(); recv(); ...
 *        data_2 = atoi(inputBuffer_0); } while(0);
 *   buffer_0[10] = {0};
 *   if (data_2 >= 0 && data_2 < 10)
 *       buffer_0[data_2] = 1;
 *
 * Expected path conditions for the array
 * access sink:
 *   (data_2, GE, 0)  -- from "data_2 >= 0"
 *   (data_2, LT, 10) -- from "data_2 < 10"
 *
 * The R212 drop checks for any LT/LE with
 * positive rhs. If `(data_2, LT, 10)` is
 * present, the FP should drop. If not, the
 * predecessor walk in
 * `OutOfBoundsChecker.collectIndexPathBounds`
 * is failing to find the Branch in
 * `do_exit_3`.
 */
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R46043GoodB2GPathCondDebug {

    private static final Path SRC = Paths.get(
            "D:\\work\\tools\\testcase",
            "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases",
            "CWE121_Stack_Based_Buffer_Overflow", "s01",
            "CWE121_Stack_Based_Buffer_Overflow"
                    + "__CWE129_connect_socket_01.c");

    @Test
    void dumpGoodB2GSink() throws IOException {
        if (!Files.exists(SRC)) {
            System.out.println("missing source");
            return;
        }
        String raw = new String(Files.readAllBytes(SRC));
        TacProgram prog = new TacBuilder()
                .build(TacDemo.parse(raw));
        InMemoryGlobalTACStore store =
                new InMemoryGlobalTACStore();
        store.register(prog, SRC.toString());
        CheckerRegistry reg = DefaultCheckerRegistry.outOfBoundsOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(
                store, reg, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== Findings ===");
        for (Finding f : reporter.findings()) {
            String fname = (f.function() != null
                    && f.function().name() != null)
                    ? f.function().name() : "";
            System.out.println("  fn=" + fname
                    + " msg=" + f.message());
        }
        // Also dump the function IR.
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().equals("goodB2G")) continue;
            System.out.println("\n=== goodB2G IR ("
                    + fn.blockCount() + " blocks) ===");
            for (var b : fn.blocks()) {
                System.out.println("--- " + b.label()
                        + " pred=" + b.predecessors()
                        + " succ=" + b.successors() + " ---");
                for (var ins : b.instructions()) {
                    System.out.println("  " + ins);
                }
            }
        }
    }
}
