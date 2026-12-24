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

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * R398: dump the full TAC IR for goodG2B to see the actual
 * alloca() call shape and the data buffer assignments.
 */
class R398Cwe126TacDumpTest {

    private static final Path GOOD_FILE = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases", "CWE126_Buffer_Overread", "s01",
            "CWE126_Buffer_Overread__char_alloca_loop_01.c");

    @Test
    void dumpTac() throws IOException {
        assumeTrue(Files.isRegularFile(GOOD_FILE), "Juliet fixture missing");
        String src = Files.readString(GOOD_FILE);
        var prog = new TacBuilder().build(TacDemo.parse(src));
        for (var fn : prog.functions()) {
            if (fn.name().equals("goodG2B")) {
                System.out.println("==== R398 TAC for goodG2B ====");
                for (var block : fn.blocks()) {
                    System.out.println("--- block " + block.label() + " ---");
                    for (var ins : block.instructions()) {
                        System.out.println("  " + ins + " [class=" + ins.getClass().getSimpleName() + "]");
                        if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Call call) {
                            System.out.println("    callee=" + call.function() + " [class=" + call.function().getClass().getSimpleName() + "]");
                            if (call.function() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst cc) {
                                System.out.println("    calleeName=" + cc.value());
                            }
                        }
                        if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Cast ca) {
                            System.out.println("    cast target=" + ca.target() + " source=" + ca.source());
                            if (ca.target() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tv) {
                                System.out.println("    cast target.name=" + tv.name() + " target.version=" + tv.version());
                            }
                            if (ca.source() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar sv) {
                                System.out.println("    cast source.name=" + sv.name() + " source.version=" + sv.version());
                            }
                        }
                    }
                }
            }
        }
    }
}
