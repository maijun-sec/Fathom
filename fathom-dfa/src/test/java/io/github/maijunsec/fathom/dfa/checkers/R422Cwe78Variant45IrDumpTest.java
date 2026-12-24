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

import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

public class R422Cwe78Variant45IrDumpTest {
    private static final String ROOT =
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
          + "/C/testcases/CWE78_OS_Command_Injection/s01/";

    @Test
    void dump_45() throws Exception {
        String filename = "CWE78_OS_Command_Injection__char_connect_socket_execlp_45.c";
        Path p = Path.of(ROOT + filename);
        String src = Files.readString(p);
        String srcForParse = JulietSupport.withHeader(src, p.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(srcForParse));
        for (TacFunction fn : prog.functions()) {
            System.out.println("=== FUNCTION " + fn.name() + " ===");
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
