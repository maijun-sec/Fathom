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
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assumptions.assumeTrue;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R398: Diagnostic for the CWE-126 char_alloca_loop_01 GOOD case
 * over-fire. The previous R392/R386 v2 attempts returned 0 Δ because
 * the Z3 query was "do path constraints + i >= 100 hold?" returning
 * UNSAT — but in fact it returns SAT with an empty model.
 *
 * <p>The hypothesis: path conditions are NOT being collected for the
 * {@code for (i = 0; i < destLen; i++)} loop in the actual Juliet
 * TAC. Or the bound for {@code data} is being miscalculated (e.g.
 * the Assign chain doesn't reach the alloca() call result).
 *
 * <p>This test prints the actual findings (and previously, debug
 * trace info from OutOfBoundsChecker) to drive the R398 fix.
 */
class R398Cwe126DataPointerBoundDiagnosticTest {

    private static final Path GOOD_FILE = Path.of(
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
            "C", "testcases", "CWE126_Buffer_Overread", "s01",
            "CWE126_Buffer_Overread__char_alloca_loop_01.c");

    @Test
    void runGoodOnly() throws IOException {
        assumeTrue(Files.isRegularFile(GOOD_FILE), "Juliet fixture missing");
        String src = Files.readString(GOOD_FILE);
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(src)), GOOD_FILE.getFileName().toString());
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(OutOfBoundsChecker.class)
                .build();
        FindingReporter reporter = new FindingReporter();
        new AnalysisEngine(store, reg, reporter).run();
        System.out.println("==== R398 char_alloca_loop_01 findings (post-R375/R390) ====");
        int idx = 0;
        for (Finding f : reporter.findings()) {
            System.out.println("  [" + (idx++) + "] " + f);
        }
        System.out.println("Total findings: " + reporter.size());
    }
}
