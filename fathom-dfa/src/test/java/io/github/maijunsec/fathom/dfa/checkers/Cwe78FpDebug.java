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
import java.util.Set;
import java.util.HashSet;

public class Cwe78FpDebug {
    @Test
    void findFpSource() throws Exception {
        // Look at CWE78_68a files which have B2G pattern (bad source, good sink with guard)
        // The good function has a guard that should make the sink safe
        // If the checker doesn't detect the guard, the good function is flagged as FP
        Path p = Path.of("D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases\\CWE78_OS_Command_Injection\\s01\\CWE78_OS_Command_Injection__char_connect_socket_system_68a.c");
        if (!Files.exists(p)) { System.out.println("File not found: " + p); return; }
        String src = Files.readString(p);
        String withHeader = JulietSupport.withHeader(src, "test.c");
        TacProgram prog = new TacBuilder().build(TacDemo.parse(withHeader));
        // Find all functions
        for (TacFunction fn : prog.functions()) {
            System.out.println("==== " + fn.name() + " ====");
            runTaintOnFunction(fn);
        }
    }

    void runTaintOnFunction(TacFunction fn) {
        Set<String> tainted = new HashSet<>();
        for (TacOperand.TacVar p : fn.parameters()) {
            tainted.add(p.name());
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String calleeName = calleeNameOf(c.function());
                    if (calleeName == null) continue;
                    String lower = calleeName.toLowerCase();
                    if (lower.startsWith("recv") || lower.startsWith("fgets") || lower.startsWith("fread") || lower.startsWith("scanf") || lower.startsWith("getenv") || lower.startsWith("fopen")) {
                        for (TacOperand arg : c.arguments()) {
                            if (arg instanceof TacOperand.TacVar av) tainted.add(av.name());
                        }
                        if (c.target() instanceof TacOperand.TacVar tv) tainted.add(tv.name());
                    }
                }
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar tgt
                        && a.source() instanceof TacOperand.TacVar src
                        && tainted.contains(src.name())) {
                    tainted.add(tgt.name());
                }
            }
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    String calleeName = calleeNameOf(c.function());
                    if (calleeName == null) continue;
                    String lower = calleeName.toLowerCase();
                    if (lower.startsWith("system") || lower.startsWith("exec") || lower.startsWith("popen")) {
                        System.out.println("    sink Call: " + c);
                        for (int i = 0; i < c.arguments().size(); i++) {
                            TacOperand arg = c.arguments().get(i);
                            boolean isTainted = arg instanceof TacOperand.TacVar av && tainted.contains(av.name());
                            System.out.println("      arg " + i + ": " + arg + (isTainted ? " TAINTED" : ""));
                        }
                    }
                }
            }
        }
    }

    static String calleeNameOf(TacOperand calleeOp) {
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