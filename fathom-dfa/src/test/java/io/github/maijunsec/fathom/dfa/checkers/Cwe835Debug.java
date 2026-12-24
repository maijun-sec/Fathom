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

import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/** Dumps the exact TAC shape of the Juliet CWE-835 Infinite_Loop testcase
 *  so we can see why R117-3a fires (or doesn't fire) for it. */
public final class Cwe835Debug {
    private static final Path TEST_FILE = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE835_Infinite_Loop\\CWE835_Infinite_Loop__do_true_01.c");

    private Cwe835Debug() {}

    public static void main(String[] args) throws Exception {
        String source = Files.readString(TEST_FILE);
        String withHeader = JulietSupport.withHeader(source, "test.c");
        TacProgram program = new TacBuilder().build(TacDemo.parse(withHeader));

        System.out.println("SOURCE: " + TEST_FILE);
        for (TacFunction function : program.functions()) {
            if (function.name().contains("good1") || function.name().contains("bad")) {
                System.out.println();
                System.out.println("=== FUNCTION " + function.name() + " ===");
                for (TacBasicBlock block : function.blocks()) {
                    System.out.println("BLOCK " + block.label()
                            + " predecessors=" + block.predecessors()
                            + " successors=" + block.successors());
                    for (int i = 0; i < block.instructions().size(); i++) {
                        TacInstruction ins = block.instructions().get(i);
                        System.out.printf("  %02d %-16s %s%n",
                                i, ins.getClass().getSimpleName(), ins);
                    }
                }
            }
        }
    }
}
