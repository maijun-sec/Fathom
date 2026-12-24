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
/*
 * R384 (2026-08-08): diagnostic test for the
 * CWE-590 cross-TU propagation. Kept as a
 * diagnostic for future cross-TU taint
 * regressions. The main R384 verification is
 * `R384Cwe590StaticTacDumpTest`.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import java.nio.file.Files;
import java.nio.file.Path;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

class R384Cwe590Juliet51DumpTest {

    @Test
    void dumpJuliet51a51b() throws Exception {
        Path juliet = Path.of("D:/work/tools/testcase/Juliet_Test_Suite_v1.3_for_C_Cpp-master/C/testcases/CWE590_Free_Memory_Not_on_Heap");
        Path a = juliet.resolve("s04/CWE590_Free_Memory_Not_on_Heap__free_int64_t_declare_51a.c");
        Path b = juliet.resolve("s04/CWE590_Free_Memory_Not_on_Heap__free_int64_t_declare_51b.c");
        if (!Files.exists(a) || !Files.exists(b)) {
            System.out.println("[R384] missing files");
            return;
        }
        // Use the same header-prepend path as the Juliet runner.
        String aSrc = JulietSupport.withHeader(
                Files.readString(a), a.getFileName().toString());
        String bSrc = JulietSupport.withHeader(
                Files.readString(b), b.getFileName().toString());
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacBuilder.setPreserveMemberCallNameForTU(null);
        s.register(new TacBuilder().build(TacDemo.parse(aSrc)),
                a.getFileName().toString());
        s.register(new TacBuilder().build(TacDemo.parse(bSrc)),
                b.getFileName().toString());
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(FreeNonHeapChecker.class)
                .build();
        new AnalysisEngine(s, reg, reporter).run();
        int n = 0;
        for (var f : reporter.findings()) {
            n++;
            System.out.println("[R384] finding: " + f.ruleId()
                    + " fn=" + f.function().name()
                    + " " + f.message());
        }
        System.out.println("[R384] total findings: " + n);
    }
}
