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

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * R70 debug: dump the IR for Cwe253 w32CreateMutex_01.c BAD
 * to understand why the UncheckedReturnChecker doesn't
 * flag the INCORRECT check (BAD: `hMutex == INVALID_HANDLE_VALUE`
 * reduces to `if hMutex` after TAC simplification).
 */
public class R70Cwe253DebugTest {

    private static final String SRC =
            "typedef void* HANDLE;\n" +
            "HANDLE CreateMutexA(void* a, int b, const char* c);\n" +
            "void CloseHandle(HANDLE h);\n" +
            "void exit(int code);\n" +
            "void bad() {\n" +
            "    HANDLE hMutex = 0;\n" +
            "    hMutex = CreateMutexA(0, 0, 0);\n" +
            "    if (hMutex == (HANDLE)-1) {\n" +
            "        exit(1);\n" +
            "    }\n" +
            "    CloseHandle(hMutex);\n" +
            "}\n" +
            "void good() {\n" +
            "    HANDLE hMutex = 0;\n" +
            "    hMutex = CreateMutexA(0, 0, 0);\n" +
            "    if (hMutex == 0) {\n" +
            "        exit(1);\n" +
            "    }\n" +
            "    CloseHandle(hMutex);\n" +
            "}\n";

    @Test
    void dumpBadIr() {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(SRC)), "test.c");
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.uncheckedReturnOnly(), reporter);
        engine.run();
        System.out.println("=== R70Cwe253DebugTest: BAD findings ===");
        System.out.println("Total findings: " + reporter.size());
        for (Finding f : reporter.findings()) {
            System.out.println("  [" + f.kind() + "] " + f);
        }
        System.out.println("=== IR dump for bad() and good() ===");
        // Walk every function in the store and dump its IR
        store.allFunctionIds().forEach(id -> {
            store.function(id).ifPresent(fn -> {
                if (fn.name().contains("bad") || fn.name().contains("good")) {
                    System.out.println("--- " + fn.name() + " (params: " + fn.parameters() + ") ---");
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
