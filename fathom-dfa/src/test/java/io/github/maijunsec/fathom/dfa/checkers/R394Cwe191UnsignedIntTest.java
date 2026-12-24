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

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assumptions.assumeTrue;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;

/**
 * R394: CWE-191 unsigned_int case is heavily FP (98 FP per
 * per-cat). Diagnostic: run a single unsigned_int case to see
 * what the engine emits and what types the IR carries.
 */
class R394Cwe191UnsignedIntTest {

    private static final Path UNSIGNED_FILE = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases", "CWE191_Integer_Underflow", "s03",
            "CWE191_Integer_Underflow__unsigned_int_fscanf_sub_01.c");

    @Test
    void runUnsigned() throws IOException {
        assumeTrue(Files.isRegularFile(UNSIGNED_FILE), "Juliet fixture missing");
        String src = Files.readString(UNSIGNED_FILE);
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)),
                UNSIGNED_FILE.getFileName().toString());
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(IntegerOverflowChecker.class)
                .build();
        FindingReporter reporter = new FindingReporter();
        new AnalysisEngine(store, reg, reporter).run();
        System.out.println("==== R394 unsigned_int_fscanf_sub_01 findings ====");
        int idx = 0;
        for (Finding f : reporter.findings()) {
            System.out.println("  [" + (idx++) + "] " + f);
        }
        System.out.println("Total: " + reporter.size());
    }
}
