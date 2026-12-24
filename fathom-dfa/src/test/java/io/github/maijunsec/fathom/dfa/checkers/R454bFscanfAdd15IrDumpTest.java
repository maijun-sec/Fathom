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

public class R454bFscanfAdd15IrDumpTest {

    @Test
    void dump_15_31() throws Exception {
        String[] cases = {
            "char_fscanf_add_15", "char_fscanf_add_31",
            "int_fscanf_add_15", "int_fscanf_add_31",
            "char_fscanf_postinc_15", "char_fscanf_preinc_15",
            "char_fscanf_square_15", // works
        };
        String[] roots = {
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s03/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s06/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s07/",
            "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE190_Integer_Overflow/s01/",
        };
        for (int i = 0; i < cases.length; i++) {
            String c = cases[i];
            String root = roots[i];
            String f = "CWE190_Integer_Overflow__" + c + ".c";
            Path p = Path.of(root + f);
            if (!p.toFile().exists()) {
                System.out.println("R454b " + c + ": file missing");
                continue;
            }
            String src = Files.readString(p);
            String srcForParse = JulietSupport.withHeader(src, p.getFileName().toString());
            TacBuilder.setPreserveMemberCallNameForTU(null);
            TacProgram prog = new TacBuilder().build(TacDemo.parse(srcForParse));
            for (TacFunction fn : prog.functions()) {
                if (fn.name().contains("_bad")) {
                    System.out.println("=== " + c + " FUNCTION " + fn.name() + " ===");
                    for (TacBasicBlock block : fn.blocks()) {
                        System.out.println("  BLOCK " + block.label() + ":");
                        int j = 0;
                        for (TacInstruction ins : block.instructions()) {
                            System.out.println("    [" + j + "] " + ins);
                            j++;
                        }
                    }
                }
            }
        }
    }
}
