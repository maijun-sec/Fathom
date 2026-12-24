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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R451 (2026-08-10) — CWE-78 _84 (C++ class ctor/dtor) regression
 * test. The ctor writes {@code this->data = dataCopy}, the dtor
 * uses {@code this->data} in a sink (e.g. {@code execlp}). The
 * R450 IR-side class-field tagging rewrites the dtor's
 * {@code COMMAND_ARG3_0} macro const arg into a class-field
 * TacVar with the same class-field key as the ctor's first
 * Assign target. The TaintChecker R450 pre-scan then marks the
 * class-field key as tainted (because the ctor's body has a
 * taint source call), and the R450 bypass in
 * {@code functionHasReachableSinkSource} lets the dtor's
 * in-pass sink scan fire the finding.
 *
 * <p>This test is a regression guard: a refactor that breaks any
 * of the four steps (IR ctor/dtor tagging, pre-scan, bypass,
 * sink arg rewrite) would cause {@code nDtorFindings} to drop
 * below 1 and the test to fail.</p>
 */
public class R451Cwe78Flow84RegressionTest {

    private static final String ROOT =
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases";

    @Test
    public void r451Flow84CtorDtorChainEmitsFinding() throws IOException {
        Path[] paths = new Path[] {
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_console_execlp_84a.cpp"),
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_console_execlp_84_bad.cpp"),
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_console_execlp_84_goodG2B.cpp"),
        };
        for (Path p : paths) {
            Assumptions.assumeTrue(Files.isRegularFile(p), "missing: " + p);
        }

        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        for (Path p : paths) {
            String code = Files.readString(p);
            String snippet = JulietSupport.withHeader(
                    code, p.getFileName().toString());
            TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
            store.register(prog, p.getFileName().toString());
        }

        CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(), new GlobalCallGraphBuilder(store).build());
        engine.run();

        int nDtorFindings = 0;
        for (Finding f : reporter.findings()) {
            if (f.function() == null) continue;
            String n = f.function().name();
            // R451: the finding fires on the dtor (the function
            // that issues the actual sink call), not on bad().
            if (n.contains("~")) nDtorFindings++;
        }
        // R451: at least one finding on the dtor means the
        // ctor/dtor chain is wired end-to-end. A regression
        // would drop this to 0.
        assertTrue(nDtorFindings >= 1,
                "R451 regression: expected at least 1 finding on the "
                        + "dtor for the _84 family, got " + nDtorFindings);
    }
}
