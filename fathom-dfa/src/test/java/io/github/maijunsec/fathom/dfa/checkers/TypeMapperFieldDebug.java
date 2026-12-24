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

public class TypeMapperFieldDebug {

    private static String typeOf(Object o) {
        if (o == null) return "null";
        return o.getClass().getSimpleName() + "(" + o + ")";
    }

    @Test
    void checkCwe122Memcpy() throws Exception {
        // Find a CWE-122 memcpy test
        Path p = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE122_Heap_Based_Buffer_Overflow\\s01\\CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c");
        String src = Files.readString(p);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            if (fn.name().contains("bad") && !fn.name().contains("good")) {
                System.out.println("=== " + fn.name() + " ===");
                for (TacBasicBlock block : fn.blocks()) {
                    System.out.println("--- block " + block.label() + " ---");
                    for (TacInstruction ins : block.instructions()) {
                        System.out.println("  " + ins + "  (class=" + ins.getClass().getSimpleName() + ")");
                    }
                }
            }
        }
    }

    @Test
    void checkCwe122CharTypeOverrun() throws Exception {
        // Find a CWE-122 non-memcpy test (s01 directory first non-memcpy)
        Path baseDir = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE122_Heap_Based_Buffer_Overflow\\s01");
        Path p = baseDir.resolve("CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_01.c");
        if (!Files.exists(p)) {
            System.out.println("File not found: " + p);
            return;
        }
        String src = Files.readString(p);
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        for (TacFunction fn : prog.functions()) {
            System.out.println("=== " + fn.name() + " ===");
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    System.out.println("  " + ins);
                }
            }
        }
    }
}
