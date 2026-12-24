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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

public class R460TaintDiagFileTest {
    @Test
    void dumpFileTac() throws Exception {
        Path file = Path.of(
                "D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                        + "/C/testcases/CWE78_OS_Command_Injection/s03"
                        + "/CWE78_OS_Command_Injection__char_file_execlp_03.c");
        Assumptions.assumeTrue(Files.isRegularFile(file),
                "missing: " + file);
        String code = Files.readString(file);
        String snippet = JulietSupport.withHeader(
                code, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        for (TacFunction f : prog.functions()) {
            if (!f.name().contains("bad")) continue;
            System.out.println("=== " + f.name() + " ===");
            int idx = 0;
            for (TacInstruction ins : walkInstructions(f)) {
                System.out.println(idx++ + " " + ins.getClass().getSimpleName() + " " + ins);
            }
            Set<String> sources = TaintSourceScanner.defaultSources();
            java.util.Map<TacOperand.TacVar, TaintValue> sourceInit =
                    TaintSourceScanner.scan(f, sources);
            System.out.println("sourceInit keys: " + sourceInit.keySet());
            DataFlowEngine<TaintValue> engine = new DataFlowEngine<>(
                    new TaintFlowTransfer(),
                    TaintValue.TOP, TaintValue.BOTTOM);
            java.util.Map<TacOperand.TacVar, TaintValue> facts =
                    engine.analyzeIntra(f, sourceInit);
            System.out.println("facts: " + facts);
        }
    }

    private static java.util.List<TacInstruction> walkInstructions(
            TacFunction fn) {
        java.util.List<TacInstruction> out = new java.util.ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) {
            out.addAll(b.instructions());
        }
        return out;
    }
}
