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

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.tac.ir.*;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.lang.reflect.Method;

public class IntMaxVerify2 {
    public static void main(String[] args) throws Exception {
        String src = Files.readString(Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE190_Integer_Overflow\\s03\\CWE190_Integer_Overflow__int_max_add_01.c"));
        String withHeader = JulietSupport.withHeader(src, "test.c");
        var prog = new TacBuilder().build(TacDemo.parse(withHeader));
        Class<?> checkerClass = Class.forName("io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker");
        Method asConstValue = null;
        for (Method m : checkerClass.getDeclaredMethods()) {
            if (m.getName().equals("asConstValue")) asConstValue = m;
        }
        asConstValue.setAccessible(true);

        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("bad")) continue;
            System.out.println("=== " + fn.name() + " ===");
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    System.out.println("    " + ins.getClass().getSimpleName() + " : " + ins);
                    if (ins instanceof TacInstruction.Assign a) {
                        System.out.println("      target class=" + a.target().getClass().getSimpleName() + " source class=" + a.source().getClass().getSimpleName());
                        System.out.println("      target=" + a.target() + " source=" + a.source());
                        if (a.source() instanceof TacOperand.TacVar sv) {
                            System.out.println("      src var name=" + sv.name() + " version=" + sv.version() + " type=" + sv.type());
                        }
                        if (a.source() instanceof TacOperand.TacConst sc) {
                            System.out.println("      sc.value=" + sc.value() + " (class=" + sc.value().getClass().getName() + ")");
                        }
                    }
                }
            }
            // Now try the asConstValue lookup
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.BinaryOp bo) {
                        Object lv = asConstValue.invoke(null, fn, bo.left());
                        Object rv = asConstValue.invoke(null, fn, bo.right());
                        System.out.println("  BinaryOp " + bo + " | asConst(left)=" + lv + " asConst(right)=" + rv);
                    }
                }
            }
        }
    }
}