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
import java.util.Set;

public class MemcpyDebug {
    public static void main(String[] args) throws Exception {
        String src = Files.readString(Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE122_Heap_Based_Buffer_Overflow\\s01\\CWE122_Heap_Based_Buffer_Overflow__char_type_overrun_memcpy_01.c"));
        String withHeader = JulietSupport.withHeader(src, "test.c");
        var prog = new TacBuilder().build(TacDemo.parse(withHeader));
        TacFunction badFn = null;
        for (TacFunction fn : prog.functions()) {
            if (fn.name().contains("bad")) { badFn = fn; break; }
        }
        if (badFn == null) { System.out.println("No bad fn found"); return; }
        System.out.println("=== bad function: " + badFn.name() + " ===");
        Set<String> memcpys = Set.of("memcpy", "memmove", "strcpy", "strncpy");
        for (TacBasicBlock block : badFn.blocks()) {
            System.out.println("  block " + block.label() + ":");
            for (TacInstruction ins : block.instructions()) {
                System.out.println("    " + ins.getClass().getSimpleName() + " : " + ins);
                if (ins instanceof TacInstruction.Call c) {
                    String callee = calleeName(c.function());
                    if (memcpys.contains(callee)) {
                        System.out.println("      >>> memcpy-like call!");
                        for (int i = 0; i < c.arguments().size(); i++) {
                            TacOperand arg = c.arguments().get(i);
                            String val = "const:" + arg;
                            if (arg instanceof TacOperand.TacVar tv) {
                                val = "var:" + tv.name() + " type=" + tv.type();
                            }
                            System.out.println("        arg " + i + ": " + val);
                        }
                    }
                }
            }
        }
    }
    static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }
}