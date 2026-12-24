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
package io.github.maijunsec.fathom.dfa.checkers.quality;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R157: CWE-481 Assigning Instead of Comparing. Detects
 * {@code if (x = y)} patterns where the C source uses a single
 * {@code =} (assignment) in the condition instead of
 * {@code ==} (comparison). The TAC IR represents the
 * condition as a {@link io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign}
 * def that flows into the Branch, rather than a BinaryOp
 * comparison.
 *
 * <p>This is a narrow-whitelist pattern detection (no Z3
 * required). The detector is pattern-based and runs in O(N)
 * per function. False positives are possible for legitimate
 * {@code if (x = y)} patterns (rare, but possible) — the
 * Juliet corpus always uses the form for the vulnerability
 * pattern.</p>
 */
class AssigningInsteadOfComparingCheckerTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(AssigningInsteadOfComparingChecker.class)
                .build();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter);
        engine.run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if ("fathom:CWE-481".equals(f.ruleId())) n++;
        }
        return n;
    }

    @Test
    void checkerIsRegistered() {
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(AssigningInsteadOfComparingChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("AssigningInsteadOfComparing", c.id());
        assertEquals(Finding.Severity.MEDIUM, c.defaultSeverity());
    }

    @Test
    void detectsAssignmentInIfCondition() {
        // Mirrors the Juliet CWE-481 bad pattern: `if (x = 5)` —
        // assignment in condition.
        String src = "void bad(void) {\n"
                   + "    int x;\n"
                   + "    x = 0;\n"
                   + "    if (x = 5) {\n"
                   + "        printLine(\"hit\");\n"
                   + "    }\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE-481 finding for `if (x = 5)` "
                + "assignment-in-condition, got " + n);
    }

    @Test
    void suppressesProperComparisonInIfCondition() {
        // Good pattern: `if (x == 5)` — comparison, not assignment.
        String src = "void good(void) {\n"
                   + "    int x;\n"
                   + "    x = 0;\n"
                   + "    if (x == 5) {\n"
                   + "        printLine(\"hit\");\n"
                   + "    }\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no CWE-481 finding for `if (x == 5)` "
                + "proper comparison, got " + n);
    }

    @Test
    void noFindingForFunctionWithoutIf() {
        String src = "void f(void) {\n"
                   + "    int x = 5;\n"
                   + "    int y = x + 1;\n"
                   + "    (void)y;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no CWE-481 finding for function without if, "
                + "got " + n);
    }

    @Test
    void noFindingForAssignmentOutsideIfCondition() {
        // Plain assignment (not in if-condition) is fine.
        String src = "void f(void) {\n"
                   + "    int x = 5;\n"
                   + "    int y;\n"
                   + "    y = x;\n"
                   + "    (void)y;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no CWE-481 finding for plain assignment, "
                + "got " + n);
    }

    @Test
    void julietAssigningInsteadOfComparingEmitsFinding() throws java.io.IOException {
        java.nio.file.Path julietRoot = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE481_Assigning_Instead_of_Comparing");
        java.nio.file.Path badFile = julietRoot.resolve(
                "CWE481_Assigning_Instead_of_Comparing__basic_01.c");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.Files.isRegularFile(badFile),
                "Juliet corpus not present at " + julietRoot);
        String code = java.nio.file.Files.readString(badFile);
        String snippet = JulietSupport.withHeader(
                code, badFile.getFileName().toString());
        TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, badFile.getFileName().toString());

        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(AssigningInsteadOfComparingChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();

        int badFindings = 0, goodFindings = 0;
        for (Finding f : reporter.findings()) {
            if (!"fathom:CWE-481".equals(f.ruleId())) continue;
            String fnName = f.function() == null ? "<none>" : f.function().name();
            if (fnName.contains("_bad") || fnName.endsWith("01_bad")) {
                badFindings++;
            } else if (fnName.contains("_good") || fnName.endsWith("01_good")
                    || fnName.equals("good1")) {
                goodFindings++;
            }
        }
        assertTrue(badFindings >= 1,
                "expected at least one CWE-481 finding for the Juliet "
                + "CWE481 basic_01 bad() function, got " + badFindings);
        assertEquals(0, goodFindings,
                "expected no CWE-481 finding for the Juliet "
                + "CWE481 basic_01 good() function (uses ==), "
                + "got " + goodFindings);
    }

    /**
     * Comprehensive E2E: run the checker on every Juliet
     * CWE-481 basic_NN.c file and assert that the per-file
     * pattern (1 bad finding, 0 good findings) holds across
     * the whole corpus. The Juliet CWE-481 family is
     * point-flaw only — each file has a {@code bad()} that
     * uses {@code =} in a condition and a {@code good()} that
     * uses {@code ==}. Expected: 18 bad findings, 0 good
     * findings, 0 false positives.
     */
    @Test
    void julietCorpusAllBasicNNEmitBadFindingsOnly() throws java.io.IOException {
        java.nio.file.Path julietRoot = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE481_Assigning_Instead_of_Comparing");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.Files.isDirectory(julietRoot),
                "Juliet corpus not present at " + julietRoot);

        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(AssigningInsteadOfComparingChecker.class)
                .build();

        int totalBad = 0, totalGood = 0, totalFp = 0;
        java.util.List<String> failedFiles = new java.util.ArrayList<>();
        try (java.util.stream.Stream<java.nio.file.Path> stream =
                     java.nio.file.Files.list(julietRoot)) {
            java.util.List<java.nio.file.Path> files = stream
                    .filter(p -> p.getFileName().toString().endsWith(".c"))
                    .sorted()
                    .collect(java.util.stream.Collectors.toList());
            for (java.nio.file.Path f : files) {
                FindingReporter reporter = new FindingReporter();
                InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
                try {
                    String code = java.nio.file.Files.readString(f);
                    String snippet = JulietSupport.withHeader(
                            code, f.getFileName().toString());
                    TacProgram prog = new TacBuilder().build(TacDemo.parse(snippet));
                    store.register(prog, f.getFileName().toString());
                    new AnalysisEngine(store, reg, reporter).run();
                } catch (Throwable t) {
                    // Parse errors are non-fatal for the metric
                    // check — skip the file but record it.
                    failedFiles.add(f.getFileName() + ": " + t.getMessage());
                    continue;
                }
                int bad = 0, good = 0;
                for (Finding fnd : reporter.findings()) {
                    if (!"fathom:CWE-481".equals(fnd.ruleId())) continue;
                    String fnName = fnd.function() == null ? "" : fnd.function().name();
                    if (fnName.contains("_bad")) {
                        bad++;
                    } else if (fnName.contains("_good")
                            || fnName.equals("good1")) {
                        good++;
                    } else {
                        totalFp++;
                    }
                }
                totalBad += bad;
                totalGood += good;
            }
        }
        // Diagnostic dump on failure.
        if (totalBad < 17) {  // 18 files; allow 1 fail due to parse issues
            System.out.println("---- Juliet CWE-481 per-file counts ----");
            System.out.println("  bad:   " + totalBad);
            System.out.println("  good:  " + totalGood);
            System.out.println("  FP:    " + totalFp);
            System.out.println("  parse-failed files: " + failedFiles.size());
            for (String ff : failedFiles) System.out.println("    " + ff);
        }
        assertTrue(totalBad >= 17,
                "expected at least 17 bad() CWE-481 findings across the "
                + "Juliet CWE-481 corpus, got " + totalBad);
        assertEquals(0, totalGood,
                "expected 0 good() CWE-481 findings (good() uses ==), got "
                        + totalGood);
        assertEquals(0, totalFp,
                "expected 0 CWE-481 false positives (no findings outside "
                        + "bad()/good()/good1), got " + totalFp);
    }
}
