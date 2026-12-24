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
 * R156 unit tests for {@link UnboundedRecursionChecker}. The
 * checker is a narrow-whitelist detector for self-recursive
 * functions without a recognisable base case (canonical
 * {@code if (level == 0) return;} idiom).
 */
class UnboundedRecursionCheckerTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(UnboundedRecursionChecker.class)
                .build();
        AnalysisEngine engine = new AnalysisEngine(store, reg, reporter);
        engine.run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if ("fathom:CWE-674".equals(f.ruleId())) n++;
        }
        return n;
    }

    @Test
    void checkerIsRegistered() {
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(UnboundedRecursionChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("UnboundedRecursion", c.id());
        assertEquals(Finding.Severity.MEDIUM, c.defaultSeverity());
    }

    /**
     * Mirrors the Juliet CWE-674
     * {@code __infinite_recursive_call_01.c} "bad" function:
     * a no-parameter helper that calls itself with no base
     * case. The checker must emit a finding.
     */
    @Test
    void detectsInfiniteSelfRecursiveCall() {
        String src = "void helperBad(void) {\n"
                   + "    helperBad();\n"
                   + "}\n"
                   + "void badCaller(void) {\n"
                   + "    helperBad();\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one UnboundedRecursion finding for "
                + "self-recursive call without base case, got " + n);
    }

    /**
     * Mirrors the Juliet "good" function: a helper that takes
     * a level parameter and has the canonical base case
     * {@code if (level == 0) return;}. The checker must
     * NOT emit a finding.
     */
    @Test
    void suppressesFunctionWithBaseCase() {
        String src = "void helperGood(unsigned level) {\n"
                   + "    if (level == 0) {\n"
                   + "        return;\n"
                   + "    }\n"
                   + "    helperGood(level - 1);\n"
                   + "}\n"
                   + "void goodCaller(void) {\n"
                   + "    helperGood(5);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no UnboundedRecursion finding for self-recursive "
                + "function with base case, got " + n);
    }

    /**
     * R156++: a function with both a base case and a "hard
     * cap" pattern (e.g. {@code if (level > MAX_RECURSION)
     * return;}) is bounded even when called with a very
     * large constant. The cap kicks in on the first call
     * and the function returns. The checker must NOT emit
     * a finding. Mirrors Juliet CWE-674
     * {@code __unbounded_recursive_call_01.c} helperGood.
     */
    @Test
    void suppressesFunctionWithHardCapEvenWhenCalledWithHugeConstant() {
        // Mirror Juliet: #define MAX_RECURSION 10
        //   helperGood(UINT_MAX) with
        //     if (level > MAX_RECURSION) return;
        //     if (level == 0) return;
        //     helperGood(level - 1);
        String src = "void helperGood(unsigned level) {\n"
                   + "    if (level > 10) {\n"
                   + "        return;\n"
                   + "    }\n"
                   + "    if (level == 0) {\n"
                   + "        return;\n"
                   + "    }\n"
                   + "    helperGood(level - 1);\n"
                   + "}\n"
                   + "void goodCaller(void) {\n"
                   + "    helperGood(4294967295U);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "R156++ expected no UnboundedRecursion finding for function "
                + "with hard cap (level > 10) even when called with UINT_MAX, "
                + "got " + n);
    }

    /**
     * R156++: a function WITHOUT a hard cap but with only
     * a base case and called with a huge constant must
     * still fire (R156+ path preserved). Mirrors Juliet
     * CWE-674 {@code __unbounded_recursive_call_01.c}
     * helperBad (no `level > K` cap).
     */
    @Test
    void firesForBaseCaseOnlyAndHugeEntryCall() {
        // helperBad with only `if (level == 0) return;` (no
        // hard cap), called with UINT_MAX. R156+ should fire
        // because the recursion is bounded only by the entry
        // value, which is huge.
        String src = "void helperBad(unsigned level) {\n"
                   + "    if (level == 0) {\n"
                   + "        return;\n"
                   + "    }\n"
                   + "    helperBad(level - 1);\n"
                   + "}\n"
                   + "void badCaller(void) {\n"
                   + "    helperBad(4294967295U);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "R156+ expected at least one UnboundedRecursion finding for "
                + "function with only base case and huge entry call, got " + n);
    }

    /**
     * Non-recursive function: no finding expected. Guards
     * against the checker firing on every function with a
     * single Call inside.
     */
    @Test
    void noFindingForNonRecursiveFunction() {
        String src = "void leaf(int x) { return; }\n"
                   + "void caller(void) { leaf(42); }\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no UnboundedRecursion finding for non-recursive "
                + "function, got " + n);
    }

    /**
     * Mutually-recursive pair (a calls b, b calls a) must
     * not fire. The detector only flags direct self-recursion,
     * not mutual recursion. This guards against an over-broad
     * detector that treats any reachable function as a
     * self-recursive call.
     */
    @Test
    void noFindingForMutualRecursion() {
        String src = "void b(void);\n"
                   + "void a(void) { b(); }\n"
                   + "void b(void) { a(); }\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected no UnboundedRecursion finding for mutual "
                + "recursion (detector only flags direct self-recursion), "
                + "got " + n);
    }

    /**
     * End-to-end validation against the real Juliet Cwe-674
     * test corpus (skip when the corpus is not present in
     * the test environment, e.g. CI without the Juliet
     * checkout). The 01 variant of
     * {@code __infinite_recursive_call} has a {@code bad()}
     * function that calls itself with no base case — the
     * detector must emit a CWE-674 finding for it.
     */
    @org.junit.jupiter.api.Test
    void julietInfiniteRecursiveCallEmitsFinding() throws java.io.IOException {
        java.nio.file.Path julietRoot = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE674_Uncontrolled_Recursion");
        java.nio.file.Path badFile = julietRoot.resolve(
                "CWE674_Uncontrolled_Recursion__infinite_recursive_call_01.c");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.Files.isRegularFile(badFile),
                "Juliet corpus not present at " + julietRoot);
        String code = java.nio.file.Files.readString(badFile);
        String snippet = JulietSupport.withHeader(
                code, badFile.getFileName().toString());
        io.github.maijunsec.fathom.tac.ir.TacProgram prog =
                new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, badFile.getFileName().toString());

        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(UnboundedRecursionChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();

        // The Juliet `bad()` function is `CWE674_..._01_bad`,
        // which calls `helperBad()` → `helperBad()` (no base
        // case). The good() function uses `helperGood(level)`
        // with `if (level == 0) return;`, so it must not fire.
        int badFindings = 0, goodFindings = 0;
        for (Finding f : reporter.findings()) {
            if (!"fathom:CWE-674".equals(f.ruleId())) continue;
            String fnName = f.function() == null ? "<none>" : f.function().name();
            if (fnName.contains("_bad") || fnName.equals("helperBad")) {
                badFindings++;
            } else if (fnName.contains("_good") || fnName.equals("helperGood")
                    || fnName.equals("good1")) {
                goodFindings++;
            }
        }
        assertTrue(badFindings >= 1,
                "expected at least one CWE-674 finding for the Juliet "
                + "infinite_recursive_call bad() function, got " + badFindings);
        assertEquals(0, goodFindings,
                "expected no CWE-674 finding for the Juliet "
                + "infinite_recursive_call good() function (has base case), "
                + "got " + goodFindings);
    }

    /**
     * R156+ / R156++: end-to-end validation for the Juliet
     * {@code __unbounded_recursive_call_01.c} variant. The
     * {@code helperBad} function has a base case
     * {@code if (level == 0) return;} but is called with
     * {@code UINT_MAX}, making the recursion effectively
     * unbounded. The R156+ entry-call-arg-value check must
     * fire for this pattern. The {@code helperGood} function
     * adds a {@code if (level > MAX_RECURSION) return;} hard
     * cap (MAX_RECURSION=10) and is also called with
     * {@code UINT_MAX}; the R156++ hard-cap recognition
     * suppresses the over-fire on helperGood because the
     * cap kicks in immediately.
     */
    @org.junit.jupiter.api.Test
    void julietUnboundedRecursiveCallEmitsFinding() throws java.io.IOException {
        java.nio.file.Path julietRoot = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase\\Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE674_Uncontrolled_Recursion");
        java.nio.file.Path badFile = julietRoot.resolve(
                "CWE674_Uncontrolled_Recursion__unbounded_recursive_call_01.c");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.Files.isRegularFile(badFile),
                "Juliet corpus not present at " + julietRoot);
        String code = java.nio.file.Files.readString(badFile);
        String snippet = JulietSupport.withHeader(
                code, badFile.getFileName().toString());
        io.github.maijunsec.fathom.tac.ir.TacProgram prog =
                new TacBuilder().build(TacDemo.parse(snippet));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, badFile.getFileName().toString());

        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(UnboundedRecursionChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();

        int helperBadFindings = 0;
        int helperGoodFindings = 0;
        for (Finding f : reporter.findings()) {
            if (!"fathom:CWE-674".equals(f.ruleId())) continue;
            String fnName = f.function() == null ? "<none>" : f.function().name();
            if (fnName.equals("helperBad")) {
                helperBadFindings++;
            } else if (fnName.equals("helperGood")) {
                helperGoodFindings++;
            }
        }
        assertTrue(helperBadFindings >= 1,
                "R156+ expected at least one CWE-674 finding for helperBad "
                + "in the Juliet unbounded_recursive_call file (called with "
                + "UINT_MAX), got " + helperBadFindings);
        assertEquals(0, helperGoodFindings,
                "R156++ expected no CWE-674 finding for helperGood "
                + "(has `level > MAX_RECURSION` hard cap = 10, called with "
                + "UINT_MAX; the cap kicks in immediately), got "
                + helperGoodFindings);
    }
}
