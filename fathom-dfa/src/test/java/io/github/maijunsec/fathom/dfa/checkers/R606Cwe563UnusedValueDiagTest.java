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

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * R606-1: look at CWE-563 UNUSED_VALUE findings on CWE-606 BAD.
 * Sample 1 file and print the finding's instruction and the function
 * the instruction is in, plus a small fragment of the function's
 * instructions to see if the unused value is actually used.
 */
public class R606Cwe563UnusedValueDiagTest {

    @Test
    public void diagCwe563InCwe606() throws Exception {
        Path file = Path.of("D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master", "C", "testcases",
                "CWE606_Unchecked_Loop_Condition",
                "CWE606_Unchecked_Loop_Condition__char_connect_socket_01.c");
        if (!java.nio.file.Files.isRegularFile(file)) {
            assumeTrue(false, "Juliet CWE-606 fixture missing");
            return;
        }
        String src = Files.readString(file);
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)),
                "char_connect_socket_01.c");
        CheckerRegistry reg = DefaultCheckerRegistry.all();
        FindingReporter rep = new FindingReporter();
        new AnalysisEngine(store, reg, rep).run();
        for (Finding f : rep.findings()) {
            if (f.function() == null) continue;
            if (!f.function().name().contains("_bad")) continue;
            if (!"fathom:CWE-563".equals(f.ruleId())) continue;
            System.out.println("=== CWE-563 finding ===");
            System.out.println("Function: " + f.function().name());
            System.out.println("Message : " + f.message());
            System.out.println("Instr   : " + f.atInstruction());
            // Print 30 instructions around the atInstruction
            int idx = 0;
            int atIdx = -1;
            for (var blk : f.function().blocks()) {
                for (var ins : blk.instructions()) {
                    if (ins == f.atInstruction()) {
                        atIdx = idx;
                        break;
                    }
                    idx++;
                }
                if (atIdx >= 0) break;
            }
            // Dump all instructions in the function, marked
            idx = 0;
            for (var blk : f.function().blocks()) {
                System.out.println("BLOCK " + blk.label());
                for (var ins : blk.instructions()) {
                    String marker = (ins == f.atInstruction()) ? "  <===" : "      ";
                    System.out.println(marker + "  " + ins);
                    idx++;
                }
            }
            break;
        }
        TacBuilder.setPreserveMemberCallNameForTU(null);
    }
}
