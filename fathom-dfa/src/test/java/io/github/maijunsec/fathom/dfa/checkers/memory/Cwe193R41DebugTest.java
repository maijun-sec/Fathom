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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.StringBoundTracker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R41 debug: dump the IR for a known-FP Juliet CWE-193 case to
 * see exactly what the OOB checker sees.
 *
 * <p>Target: CWE121_Stack_Based_Buffer_Overflow__CWE193_char_declare_cpy_01.c
 * — goodG2B is the function that fires as FP. The expected fix
 * is that dataGoodBuffer[10+1] resolves to size 11 in
 * BufferSizeResolver; if that holds, the OOB checker should
 * compute bound=11, strlenBound=10, and the strcpy should NOT
 * fire (10 < 11). If the FP still fires, we need to look at
 * which leg of the OOB check is wrong.</p>
 */
class Cwe193R41DebugTest {

    @Test
    void dumpGoodG2B() throws IOException {
        Path file = Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE121_Stack_Based_Buffer_Overflow",
                "s02",
                "CWE121_Stack_Based_Buffer_Overflow__CWE193_char_declare_cpy_01.c");
        if (!Files.isRegularFile(file)) {
            System.out.println("File not found: " + file);
            return;
        }
        String src = Files.readString(file);
        String wrapped = JulietSupport.withHeader(src, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(wrapped));

        for (TacFunction fn : prog.functions()) {
            if (!fn.name().contains("goodG2B")) continue;
            System.out.println("=== " + fn.name() + " ===");
            BufferSizeResolver bss = BufferSizeResolver.forFunction(fn);
            StringBoundTracker sbt = StringBoundTracker.forFunction(fn);
            for (TacBasicBlock blk : fn.blocks()) {
                System.out.println("BLOCK " + blk.label() + " preds=" + blk.predecessors()
                        + " succs=" + blk.successors());
                for (TacInstruction ins : blk.instructions()) {
                    System.out.println("  " + ins.getClass().getSimpleName() + ": " + ins);
                    if (ins instanceof TacInstruction.Call c) {
                        String callee = calleeName(c);
                        if (callee != null && (callee.startsWith("strcpy")
                                || callee.startsWith("strcat")
                                || callee.startsWith("memcpy")
                                || callee.startsWith("memmove"))) {
                            System.out.println("    >>> CALL " + callee);
                            for (int i = 0; i < c.arguments().size(); i++) {
                                TacOperand arg = c.arguments().get(i);
                                System.out.println("    arg[" + i + "] = " + arg
                                        + "  type=" + (arg instanceof TacOperand.TacVar v ? v.type() : "n/a"));
                                if (arg instanceof TacOperand.TacVar av) {
                                    System.out.println("      bound (sizeOf) = " + bss.sizeOf(arg));
                                    System.out.println("      strlenBound = " + sbt.strlenBoundOf(arg));
                                    System.out.println("      debugInfo = " + bss.debugInfo(av.name()));
                                }
                            }
                        }
                    }
                }
            }
        }

        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = file.toAbsolutePath().toString();
        store.register(prog, tuKey);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry registry = DefaultCheckerRegistry.outOfBoundsOnly();
        AnalysisEngine engine = new AnalysisEngine(store, registry, reporter,
                new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        System.out.println("=== FINDINGS ===");
        for (Finding f : reporter.findings()) {
            String fnName = (f.function() == null) ? "?" : f.function().name();
            String kind = (f.kind() == null) ? "?" : f.kind().name();
            String sev = (f.severity() == null) ? "?" : f.severity().name();
            String msg = (f.message() == null) ? "?" : f.message();
            System.out.println("  " + kind + " on " + fnName
                    + "  severity=" + sev
                    + "  message=" + msg);
        }
    }

    private static String calleeName(TacInstruction.Call c) {
        TacOperand op = c.function();
        if (op instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return strip(s);
        if (op instanceof TacOperand.TacVar tv) return strip(tv.name());
        return null;
    }
    private static String strip(String name) {
        int idx = name.lastIndexOf('_');
        if (idx > 0) {
            String tail = name.substring(idx + 1);
            if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                return name.substring(0, idx);
            }
        }
        return name;
    }
}
