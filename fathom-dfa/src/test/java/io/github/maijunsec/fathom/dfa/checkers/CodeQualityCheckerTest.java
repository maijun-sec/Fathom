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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.Collectors;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * R117: code-quality checkers (DEADCODE / UNREACHABLE / INFINITE_LOOP /
 * USELESS_CALL / NO_EFFECT / UNUSED_VALUE).
 *
 * <p>Each test in this file builds a fresh TAC program from a
 * small C source via {@link TacDemo#parse} + {@link TacBuilder#build},
 * runs the {@link DefaultCheckerRegistry#codeQualityOnly()}
 * registry through {@link AnalysisEngine}, and asserts which
 * findings the code-quality checkers emit.</p>
 *
 * <p>The sources are hand-crafted to exercise the canonical
 * pattern each checker targets. They are intentionally short
 * and Juliet-free so that a regression on the checker itself is
 * easy to localise. Juliet-style cross-CWE coverage is added
 * later in the per-CWE Juliet drivers.</p>
 */
public class CodeQualityCheckerTest {

    /** Run a single C source through the code-quality checkers
     *  and return every finding. */
    private static List<Finding> run(String source, String filename) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = "/test/" + filename;
        store.register(prog, tuKey);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.codeQualityOnly(),
                reporter, new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }

    /** Convenience: filter findings to those whose message
     *  contains a substring. */
    private static List<Finding> filterByMessage(List<Finding> all, String needle) {
        return all.stream()
                .filter(f -> f.message() != null && f.message().contains(needle))
                .collect(Collectors.toList());
    }

    @Nested
    @DisplayName("DEADCODE checker")
    class DeadCode {

        @Test
        void reportsBlockAfterReturn() {
            // A return followed by a separate `if` block. The
            // post-return block is unreachable.
            String src = """
                    int test(int x) {
                        if (x > 0) {
                            return 1;
                        } else {
                            return -1;
                        }
                        /* unreachable: */
                        return 99;
                    }
                    """;
            List<Finding> findings = run(src, "deadcode_after_return.c");
            assertFalse(findings.isEmpty(),
                    "expected at least one DEADCODE finding, got " + findings);
            assertTrue(findings.stream().anyMatch(f ->
                            f.message() != null && f.message().contains("Dead code")),
                    "expected a finding with 'Dead code' in the message");
        }

        @Test
        void doesNotReportReachableCode() {
            // Plain straight-line code, every block reachable.
            // (We use a simple non-if body to avoid the
            // TAC builder's after_return_N glue blocks
            // for the if-then pattern; those are a builder
            // quirk, not a real dead-code signal.)
            String src = """
                    int test(int x) {
                        int y = x + 1;
                        int z = y * 2;
                        return z;
                    }
                    """;
            List<Finding> findings = run(src, "deadcode_clean.c");
            assertTrue(filterByMessage(findings, "Dead code").isEmpty(),
                    "no DEADCODE expected, got " + findings);
        }
    }

    @Nested
    @DisplayName("UNREACHABLE checker (return-then-statement)")
    class Unreachable {

        @Test
        void reportsCodeAfterReturnStatement() {
            // `return` followed by another statement in the
            // same block — the canonical "code after return"
            // pattern. The TAC builder leaves the second
            // statement in a block whose predecessor list is
            // empty (no Goto / Branch can reach it), so it
            // is structurally unreachable.
            String src = """
                    void test(int x) {
                        return;
                        x = 5;
                    }
                    """;
            List<Finding> findings = run(src, "unreachable_after_return.c");
            // We don't assert exact count (depends on the
            // builder's splitting heuristic) but at least one
            // unreachable block must be reported.
            assertTrue(filterByMessage(findings, "Unreachable code").size() >= 1,
                    "expected an UNREACHABLE finding, got " + findings);
        }
    }

    @Nested
    @DisplayName("INFINITE_LOOP checker (heuristic)")
    class InfiniteLoop {

        @Test
        void reportsForLoopWithoutBreak() {
            // for(;;) with no break/return inside.
            String src = """
                    void test() {
                        int i = 0;
                        for (;;) {
                            i = i + 1;
                        }
                    }
                    """;
            List<Finding> findings = run(src, "infinite_for.c");
            assertTrue(filterByMessage(findings, "Infinite loop").size() >= 1,
                    "expected an INFINITE_LOOP finding, got " + findings);
        }

        @Test
        void reportsWhileOneWithoutBreak() {
            String src = """
                    void test() {
                        while (1) {
                            /* no break, no return */
                        }
                    }
                    """;
            List<Finding> findings = run(src, "infinite_while.c");
            assertTrue(filterByMessage(findings, "Infinite loop").size() >= 1,
                    "expected an INFINITE_LOOP finding, got " + findings);
        }

        @Test
        void doesNotReportLoopWithBreak() {
            String src = """
                    int test() {
                        int i = 0;
                        while (1) {
                            if (i > 10) break;
                            i = i + 1;
                        }
                        return i;
                    }
                    """;
            List<Finding> findings = run(src, "infinite_with_break.c");
            assertTrue(filterByMessage(findings, "Infinite loop").isEmpty(),
                    "loop with break must not be reported, got " + findings);
        }
    }

    @Nested
    @DisplayName("USELESS_CALL checker (free(NULL) etc.)")
    class UselessCall {

        @Test
        void reportsFreeNull() {
            String src = """
                    #include <stdlib.h>
                    void test() {
                        free(0);
                    }
                    """;
            List<Finding> findings = run(src, "useless_free_null.c");
            assertTrue(filterByMessage(findings, "free(NULL)").size() >= 1,
                    "expected USELESS_CALL on free(NULL), got " + findings);
        }

        @Test
        void doesNotReportFreeOfVariable() {
            String src = """
                    #include <stdlib.h>
                    void test(void *p) {
                        free(p);
                    }
                    """;
            List<Finding> findings = run(src, "useless_free_var.c");
            assertTrue(filterByMessage(findings, "free(NULL)").isEmpty(),
                    "free(p) where p is unknown must not be reported, got " + findings);
        }
    }

    @Nested
    @DisplayName("NO_EFFECT checker (x = x)")
    class NoEffect {

        @Test
        void reportsSelfAssignment() {
            String src = """
                    void test(int x) {
                        x = x;
                    }
                    """;
            List<Finding> findings = run(src, "noeffect_self.c");
            assertTrue(filterByMessage(findings, "self-assignment").size() >= 1,
                    "expected NO_EFFECT on x = x, got " + findings);
        }

        @Test
        void doesNotReportNormalAssignment() {
            String src = """
                    void test(int x, int y) {
                        x = y;
                    }
                    """;
            List<Finding> findings = run(src, "noeffect_normal.c");
            assertTrue(filterByMessage(findings, "self-assignment").isEmpty(),
                    "x = y is not a no-effect, got " + findings);
        }
    }

    @Nested
    @DisplayName("UNUSED_VALUE checker (discarded call result)")
    class UnusedValue {

        @Test
        void reportsStrlenResultDiscarded() {
            String src = """
                    #include <string.h>
                    void test(const char *p) {
                        strlen(p);
                    }
                    """;
            List<Finding> findings = run(src, "unused_strlen.c");
            // strlen is not in the VOID_LIKE list, so the
            // discarded return value should fire.
            assertTrue(filterByMessage(findings, "never used").size() >= 1,
                    "expected UNUSED_VALUE on strlen, got " + findings);
        }

        @Test
        void doesNotReportPrintf() {
            // printf is in the VOID_LIKE set; calling it without
            // using the return value is conventional and must
            // not fire.
            String src = """
                    #include <stdio.h>
                    void test() {
                        printf("hello\\n");
                    }
                    """;
            List<Finding> findings = run(src, "unused_printf.c");
            assertTrue(filterByMessage(findings, "never used").isEmpty(),
                    "printf is conventional discard, got " + findings);
        }

        @Test
        void doesNotReportStrlenWhenUsed() {
            String src = """
                    #include <string.h>
                    int test(const char *p) {
                        int n = strlen(p);
                        return n;
                    }
                    """;
            List<Finding> findings = run(src, "unused_strlen_used.c");
            assertTrue(filterByMessage(findings, "never used").isEmpty(),
                    "strlen result is used (stored in n), got " + findings);
        }
    }
}
