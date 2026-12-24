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

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.*;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import java.nio.file.Files;
import java.nio.file.Path;

public class MacroDebug {
    @Test
    void checkR22() throws Exception {
        Path p = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE78_OS_Command_Injection\\s01\\CWE78_OS_Command_Injection__char_connect_socket_execlp_01.c");
        String src = Files.readString(p);
        // Debug: print the lines containing #define
        System.out.println("=== #define lines in source ===");
        for (String line : src.split("\\R")) {
            if (line.contains("#define")) System.out.println("  " + line);
        }
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            if (fn.name().endsWith("_bad") && !fn.name().contains("good") && !fn.name().contains("Sink") && !fn.name().contains("Source")) {
                System.out.println("--- " + fn.name() + " ---");
                int n = 0;
                for (TacBasicBlock block : fn.blocks()) {
                    for (TacInstruction ins : block.instructions()) {
                        n++;
                        String s = ins.toString();
                        if (s.contains("execlp") || s.contains("EXECLP") || s.contains("COMMAND_ARG") || s.contains("data_")) {
                            System.out.println("  " + s);
                        }
                    }
                }
                System.out.println("  (total " + n + " instructions)");
            }
        }
    }
}
