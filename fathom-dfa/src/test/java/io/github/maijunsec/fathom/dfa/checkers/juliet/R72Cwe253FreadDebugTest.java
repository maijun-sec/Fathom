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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

public class R72Cwe253FreadDebugTest {

    @Test
    void dumpFwriteIr() throws Exception {
        Path julietRoot = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE253_Incorrect_Check_of_Function_Return_Value");
        Path badFile = julietRoot.resolve("CWE253_Incorrect_Check_of_Function_Return_Value__char_fwrite_01.c");
        String src = new String(java.nio.file.Files.readAllBytes(badFile));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)), badFile.toString());
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.uncheckedReturnOnly(), reporter);
        engine.run();
        System.out.println("=== R72Cwe253FreadDebugTest: fread findings ===");
        System.out.println("Total findings: " + reporter.size());
        for (Finding f : reporter.findings()) {
            System.out.println("  " + f);
        }
        System.out.println("=== IR dump ===");
        store.allFunctionIds().forEach(id -> {
            store.function(id).ifPresent(fn -> {
                if (fn.name().contains("fwrite")) {
                    System.out.println("--- " + fn.name() + " ---");
                    for (var block : fn.blocks()) {
                        System.out.println("  block: " + block.label());
                        for (var ins : block.instructions()) {
                            System.out.println("    [" + ins.getClass().getSimpleName() + "] " + ins);
                        }
                    }
                }
            });
        });
    }
}
