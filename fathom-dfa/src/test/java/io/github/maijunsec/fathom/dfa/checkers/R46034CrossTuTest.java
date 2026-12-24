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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintProductionChecker;

/**
 * R460-34 (2026-08-13): cross-TU taint detection test.
 *
 * <p>Runs the TaintProductionChecker on a Juliet
 * CWE-78 _22 pair (22a.caller + 22b.helper, split
 * across two translation units) to verify the
 * cross-TU call graph resolution wires the
 * caller-side {@code badSource(buf)} call to the
 * helper-side {@code recv} source. Pre-R460-34 the
 * bare-name lookup collided and no cross-TU
 * finding was emitted.</p>
 */
public class R46034CrossTuTest {

    private static final String ROOT =
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master"
                    + "\\C\\testcases\\CWE78_OS_Command_Injection\\s01";

    @Test
    void cwe78_22_cross_tu_fires() throws Exception {
        Path callerFile = Path.of(ROOT,
                "CWE78_OS_Command_Injection__char_connect_socket_execlp_22a.c");
        Path helperFile = Path.of(ROOT,
                "CWE78_OS_Command_Injection__char_connect_socket_execlp_22b.c");
        Assumptions.assumeTrue(Files.isRegularFile(callerFile),
                "missing: " + callerFile);
        Assumptions.assumeTrue(Files.isRegularFile(helperFile),
                "missing: " + helperFile);
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        for (Path f : List.of(callerFile, helperFile)) {
            String code = Files.readString(f);
            String snippet = JulietSupport.withHeader(
                    code, f.getFileName().toString());
            TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
            store.register(prog, f.getFileName().toString());
        }
        new GlobalCallGraphBuilder(store).build();
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(TaintProductionChecker.class).build();
        new AnalysisEngine(store, r, reporter).run();
        int r460 = 0;
        for (Finding fnd : reporter.findings()) {
            if (TaintProductionChecker.RULE_ID
                    .equals(fnd.ruleId())) {
                r460++;
            }
        }
        System.out.println("R460-34 cwe78_22_cross_tu: R460-23 findings = "
                + r460);
        // The CWE-78 _22 BAD case has a `bad()`
        // function in 22a.c that calls
        // `badSource(buf)` (in 22b.c) and then
        // `execlp("sh", "sh", "-c", buf)`. The cross-TU
        // call graph must wire 22a.c's call site to
        // 22b.c's badSource, which calls recv.
        // Without cross-TU, R460-23 fires 0. With
        // cross-TU, R460-23 should fire >= 1.
        assertTrue(r460 >= 1,
                "R460-34: expected at least 1 R460-23 cross-TU finding; got "
                        + r460 + "\nAll findings:\n" + reporter.findings());
    }
}
