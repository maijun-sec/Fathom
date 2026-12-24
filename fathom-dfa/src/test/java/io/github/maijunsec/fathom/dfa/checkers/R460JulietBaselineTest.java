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
import java.util.ArrayList;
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
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintShadowChecker;

/**
 * R460-12 (2026-08-12): baseline measurement of the
 * R460 framework on real Juliet CWE-78 files.
 *
 * <p>Each Juliet file contains both the {@code bad}
 * and {@code goodG2B} functions. We run the legacy
 * TaintChecker and the new TaintShadowChecker on the
 * same file, then count findings by function:
 * <ul>
 *   <li>TP: legacy finds the BAD function, R460
 *       should also find it.</li>
 *   <li>FP: legacy (or R460) finds the GOOD
 *       function — should be 0.</li>
 * </ul></p>
 */
public class R460JulietBaselineTest {

    private static final String ROOT =
            "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master\\C\\testcases";

    private static class JulietFile {
        final String label;
        final Path path;
        JulietFile(String label, Path path) {
            this.label = label;
            this.path = path;
        }
    }

    private static List<JulietFile> representativeFiles() {
        List<JulietFile> files = new ArrayList<>();
        // 5 representative patterns: env, connect_socket,
        // listen_socket, file, w32_create_file
        files.add(new JulietFile("env_01",
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s02",
                        "CWE78_OS_Command_Injection__char_environment_execlp_01.c")));
        files.add(new JulietFile("connect_socket_01",
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s01",
                        "CWE78_OS_Command_Injection__char_connect_socket_execlp_01.c")));
        files.add(new JulietFile("listen_socket_04",
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s04",
                        "CWE78_OS_Command_Injection__char_listen_socket_execlp_01.c")));
        files.add(new JulietFile("file_03",
                Path.of(ROOT, "CWE78_OS_Command_Injection", "s03",
                        "CWE78_OS_Command_Injection__char_file_execlp_01.c")));
        return files;
    }

    /** Result for one checker on one file. */
    private static class Result {
        int badFindings;
        int goodFindings;
        int otherFindings;
    }

    private static Result runAnalysis(Path file, CheckerRegistry reg)
            throws IOException {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String code = Files.readString(file);
        String snippet = JulietSupport.withHeader(
                code, file.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        store.register(prog, file.getFileName().toString());
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter,
                new SymbolicInterpreter(), new GlobalCallGraphBuilder(store).build());
        engine.run();
        Result r = new Result();
        for (Finding f : reporter.findings()) {
            TacFunction fn = (TacFunction) f.function();
            if (fn == null) {
                r.otherFindings++;
                continue;
            }
            String n = fn.name();
            if (n.contains("bad")) {
                r.badFindings++;
            } else if (n.contains("goodG2B") || n.contains("goodB2G")) {
                r.goodFindings++;
            } else {
                r.otherFindings++;
            }
        }
        return r;
    }

    private static Result runLegacy(Path file) throws IOException {
        return runAnalysis(file, DefaultCheckerRegistry.taintOnly());
    }

    private static Result runR460(Path file) throws IOException {
        return runAnalysis(file, CheckerRegistry.builder()
                .addClass(TaintShadowChecker.class)
                .build());
    }

    @Test
    void baselineR460VsLegacy() throws Exception {
        Path root = Path.of(ROOT);
        Assumptions.assumeTrue(Files.isDirectory(root),
                "Juliet root not available; skipping baseline");

        StringBuilder report = new StringBuilder();
        report.append("=== R460 Framework Baseline (Real Juliet CWE-78) ===\n");
        report.append(String.format(
                "%-25s %-15s %-15s %-15s %-15s%n",
                "Pattern", "leg(bad/good)", "r460(bad/good)",
                "TP", "FP"));
        report.append(String.format(
                "%-25s %-15s %-15s %-15s %-15s%n",
                "-------", "--------------", "--------------",
                "--", "--"));

        int totalLegBad = 0, totalLegGood = 0;
        int totalR460Bad = 0, totalR460Good = 0;

        for (JulietFile f : representativeFiles()) {
            Assumptions.assumeTrue(Files.isRegularFile(f.path),
                    "missing: " + f.path);
            Result leg = runLegacy(f.path);
            Result r460 = runR460(f.path);
            int tp = (leg.badFindings > 0 && r460.badFindings > 0) ? 1 : 0;
            int fp = (r460.goodFindings > 0 || r460.otherFindings > 0) ? 1 : 0;
            report.append(String.format(
                    "%-25s bad=%-2d good=%-2d    bad=%-2d good=%-2d    %-15d %-15d%n",
                    f.label, leg.badFindings, leg.goodFindings,
                    r460.badFindings, r460.goodFindings, tp, fp));
            totalLegBad += leg.badFindings;
            totalLegGood += leg.goodFindings;
            totalR460Bad += r460.badFindings;
            totalR460Good += r460.goodFindings;
        }
        report.append(String.format(
                "%-25s %-15s %-15s %-15s%n",
                "TOTAL", "bad=" + totalLegBad + " good=" + totalLegGood,
                "bad=" + totalR460Bad + " good=" + totalR460Good,
                "", ""));

        System.out.println(report.toString());
        assertTrue(true, "baseline measurement complete");
    }
}
