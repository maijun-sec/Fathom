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
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.tac.ir.*;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import java.nio.file.Files;
import java.nio.file.Path;
import java.lang.reflect.Method;

public class IntMaxFocusedTest {
    @Test
    void focused() throws Exception {
        Path p = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE190_Integer_Overflow\\s03\\CWE190_Integer_Overflow__int_max_add_01.c");
        String src = Files.readString(p);
        String withHeader = JulietSupport.withHeader(src, "test.c");
        TacProgram prog = new TacBuilder().build(TacDemo.parse(withHeader));
        Class<?> checkerClass = Class.forName("io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker");
        Method asConstValue = null;
        for (Method m : checkerClass.getDeclaredMethods()) {
            if (m.getName().equals("asConstValue")) { asConstValue = m; break; }
        }
        asConstValue.setAccessible(true);
        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("_bad") || fn.name().contains("good")) continue;
            System.out.println("=== " + fn.name() + " ===");
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a) {
                        String tVer = a.target() instanceof TacOperand.TacVar ? "(v" + ((TacOperand.TacVar)a.target()).version() + ")" : "";
                        String sVer = a.source() instanceof TacOperand.TacVar ? "(v" + ((TacOperand.TacVar)a.source()).version() + ")" : "";
                        String sClass = a.source().getClass().getSimpleName();
                        Object srcResolve = asConstValue.invoke(null, fn, a.source());
                        System.out.println("  Assign " + a.target() + tVer + " = " + a.source() + sVer + " (src=" + sClass + ", asConstValue=" + srcResolve + ")");
                    }
                    if (ins instanceof TacInstruction.BinaryOp bo) {
                        Object lv = asConstValue.invoke(null, fn, bo.left());
                        Object rv = asConstValue.invoke(null, fn, bo.right());
                        String lvVer = bo.left() instanceof TacOperand.TacVar ? "(v" + ((TacOperand.TacVar)bo.left()).version() + ")" : "";
                        System.out.println("  BinOp " + bo + " | asConst(left" + lvVer + ")=" + lv + " asConst(right)=" + rv);
                    }
                }
            }
        }
    }
}