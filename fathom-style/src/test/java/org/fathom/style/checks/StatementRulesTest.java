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
package org.fathom.style.checks;

import static org.fathom.style.RuleTestSupport.count;
import static org.fathom.style.RuleTestSupport.run;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.fathom.reporter.Finding;

/**
 * Tests for the statement and control flow rules.
 *
 * <p>Every rule gets two tests: one snippet that has to produce exactly
 * one finding, and one snippet that has to produce none. The snippets are
 * self contained C++ that the front end of the analysis engine parses
 * without any include path.</p>
 */
class StatementRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── unreachable code ───────────────────────

    @Test
    void unreachableStatementIsReported() {
        String src = """
                int f() {
                    return 1;
                    int x = 2;
                    return x;
                }
                """;
        assertEquals(1, count(new UnreachableStatementChecker(), src));
    }

    @Test
    void reachableStatementIsAccepted() {
        String src = """
                int f(int a) {
                    int x = 1;
                    if (a > 0) { return 1; }
                    return x;
                }
                """;
        assertEquals(0, count(new UnreachableStatementChecker(), src));
    }

    @Test
    void unreachableCodeAfterExitIsReported() {
        String src = """
                int f() {
                    return 1;
                    int x = 2;
                    return x;
                }
                """;
        assertEquals(1, count(new UnreachableCodeAfterExitChecker(), src));
    }

    @Test
    void codeAfterNoExitIsAccepted() {
        String src = """
                int f(int a) {
                    int x = 1;
                    if (a > 0) { return 1; }
                    return x;
                }
                """;
        assertEquals(0, count(new UnreachableCodeAfterExitChecker(), src));
    }

    @Test
    void deadCodeAfterReturnIsReported() {
        String src = """
                int f() {
                    return 1;
                    int x = 2;
                    return x;
                }
                """;
        assertEquals(1, count(new DeadCodeAfterReturnChecker(), src));
    }

    @Test
    void codeBeforeReturnIsAccepted() {
        String src = """
                int f(int a) {
                    if (a > 0) { return 1; }
                    return 2;
                }
                """;
        assertEquals(0, count(new DeadCodeAfterReturnChecker(), src));
    }

    @Test
    void deadCodeAfterBreakIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        break;
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new DeadCodeAfterBreakChecker(), src));
    }

    @Test
    void breakAtTheEndIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        break;
                    }
                }
                """;
        assertEquals(0, count(new DeadCodeAfterBreakChecker(), src));
    }

    @Test
    void deadCodeAfterContinueIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        continue;
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new DeadCodeAfterContinueChecker(), src));
    }

    @Test
    void continueAtTheEndIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        continue;
                    }
                }
                """;
        assertEquals(0, count(new DeadCodeAfterContinueChecker(), src));
    }

    @Test
    void deadCodeAfterGotoIsReported() {
        String src = """
                void f(int a) {
                    goto done;
                    a = 1;
                done:
                    a = 2;
                }
                """;
        assertEquals(1, count(new DeadCodeAfterGotoChecker(), src));
    }

    @Test
    void gotoToTheNextStatementIsAccepted() {
        String src = """
                void f(int a) {
                    goto done;
                done:
                    a = 2;
                }
                """;
        assertEquals(0, count(new DeadCodeAfterGotoChecker(), src));
    }

    @Test
    void unreachableStatementAfterBreakIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        break;
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new UnreachableStatementChecker(), src));
    }

    @Test
    void statementBehindALabelStaysReachable() {
        // The label is a jump target, so the statement behind it can still
        // be reached and the rule must leave it alone.
        String src = """
                void f(int a) {
                    return;
                done:
                    a = 1;
                }
                """;
        assertEquals(0, count(new UnreachableStatementChecker(), src));
    }

    @Test
    void codeAfterBreakIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        break;
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new UnreachableCodeAfterExitChecker(), src));
    }

    @Test
    void codeBehindALabelStaysReachable() {
        String src = """
                void f(int a) {
                    return;
                done:
                    a = 1;
                }
                """;
        assertEquals(0, count(new UnreachableCodeAfterExitChecker(), src));
    }

    @Test
    void deadCodeAfterReturnInANestedBlockIsReported() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        return 1;
                        int x = 2;
                    }
                    return 0;
                }
                """;
        assertEquals(1, count(new DeadCodeAfterReturnChecker(), src));
    }

    @Test
    void statementBehindALabelIsNotDeadCodeAfterReturn() {
        String src = """
                int f(int a) {
                    return 1;
                done:
                    a = 1;
                }
                """;
        assertEquals(0, count(new DeadCodeAfterReturnChecker(), src));
    }

    @Test
    void deadCodeAfterBreakInASwitchIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                            a();
                        default:
                            break;
                    }
                }
                void a();
                """;
        assertEquals(1, count(new DeadCodeAfterBreakChecker(), src));
    }

    @Test
    void caseLabelBehindABreakStaysReachable() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        case 2:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new DeadCodeAfterBreakChecker(), src));
    }

    @Test
    void deadCodeAfterContinueInAForLoopIsReported() {
        String src = """
                void f(int a) {
                    for (int i = 0; i < 3; i++) {
                        continue;
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new DeadCodeAfterContinueChecker(), src));
    }

    @Test
    void statementBehindALabelIsNotDeadCodeAfterContinue() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        continue;
                    done:
                        a = 1;
                    }
                }
                """;
        assertEquals(0, count(new DeadCodeAfterContinueChecker(), src));
    }

    @Test
    void deadCodeAfterGotoInANestedBlockIsReported() {
        String src = """
                void f(int a) {
                    {
                        goto done;
                        a = 1;
                    }
                done:
                    a = 2;
                }
                """;
        assertEquals(1, count(new DeadCodeAfterGotoChecker(), src));
    }

    @Test
    void caseLabelBehindAGotoStaysReachable() {
        String src = """
                void f(int a) {
                    switch (a) {
                        case 1:
                            goto done;
                        case 2:
                            break;
                    }
                done:
                    a = 2;
                }
                """;
        assertEquals(0, count(new DeadCodeAfterGotoChecker(), src));
    }

    // ─────────────────────── writes and reads ───────────────────────

    @Test
    void localWriteWithoutReadIsReported() {
        String src = """
                int f() {
                    int x = 0;
                    x = 1;
                    return 0;
                }
                """;
        assertEquals(1, count(new UnnecessaryLocalWriteChecker(), src));
    }

    @Test
    void localWriteWithReadIsAccepted() {
        String src = """
                int f() {
                    int x = 0;
                    g(x);
                    x = 1;
                    return x;
                }
                void g(int);
                """;
        assertEquals(0, count(new UnnecessaryLocalWriteChecker(), src));
    }

    @Test
    void localWriteOverwrittenBeforeAnyReadIsReported() {
        // The value of the initialiser is never read: the second write
        // replaces it. That is the defect MISRA C++:2023 0.1.1 names.
        String src = """
                int f() {
                    int x = 0;
                    x = 1;
                    return x;
                }
                """;
        assertEquals(1, count(new UnnecessaryLocalWriteChecker(), src));
    }

    @Test
    void localWriteMatchesMisraExample() throws IOException {
        // 0.1.1.cpp holds three unnecessary writes: the initialiser of x,
        // the initialiser of y and the write "y = a * 2". The compliant
        // function h reads every value before it is overwritten.
        String src = example("0.1.1");
        List<Finding> findings = run(new UnnecessaryLocalWriteChecker(), src);
        assertEquals(3, findings.size(),
                "the example holds three unnecessary writes :: " + messages(findings));
    }

    @Test
    void parameterWriteWithoutReadIsReported() {
        String src = """
                void f(int x) {
                    x = 1;
                }
                """;
        assertEquals(1, count(new UnnecessaryParameterWriteChecker(), src));
    }

    @Test
    void parameterWriteWithReadIsAccepted() {
        String src = """
                void f(int x) {
                    g(x);
                }
                void g(int);
                """;
        assertEquals(0, count(new UnnecessaryParameterWriteChecker(), src));
    }

    @Test
    void localWriteThatIsReadIsAccepted() {
        // The same shape as the reported case, but the value of the write
        // is read before it is overwritten, so nothing is lost.
        String src = """
                int f() {
                    int x = 0;
                    return x;
                }
                """;
        assertEquals(0, count(new UnnecessaryLocalWriteChecker(), src));
    }

    @Test
    void parameterWrittenTwiceIsReported() {
        String src = """
                void f(int x) {
                    x = 1;
                    x = 2;
                }
                """;
        assertEquals(1, count(new UnnecessaryParameterWriteChecker(), src));
    }

    @Test
    void parameterWrittenAndThenReadIsAccepted() {
        String src = """
                void f(int x) {
                    x = 1;
                    g(x);
                }
                void g(int);
                """;
        assertEquals(0, count(new UnnecessaryParameterWriteChecker(), src));
    }

    // ─────────────────────── switch ───────────────────────

    @Test
    void switchFallthroughIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            a();
                            break;
                        case 2:
                            b();
                        default:
                            c();
                            break;
                    }
                }
                void a();
                void b();
                void c();
                """;
        assertEquals(1, count(new SwitchFallthroughChecker(), src));
    }

    @Test
    void switchWithoutFallthroughIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            a();
                            break;
                        case 2:
                            b();
                            break;
                        default:
                            c();
                            break;
                    }
                }
                void a();
                void b();
                void c();
                """;
        assertEquals(0, count(new SwitchFallthroughChecker(), src));
    }

    @Test
    void emptySwitchIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                    }
                }
                """;
        assertEquals(1, count(new EmptySwitchChecker(), src));
    }

    @Test
    void switchWithAClauseIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new EmptySwitchChecker(), src));
    }

    @Test
    void defaultInTheMiddleIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        default:
                            break;
                        case 2:
                            break;
                    }
                }
                """;
        assertEquals(1, count(new DefaultNotFirstOrLastChecker(), src));
    }

    @Test
    void defaultAtTheEndIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        default:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new DefaultNotFirstOrLastChecker(), src));
    }

    @Test
    void switchWithOneClauseIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                    }
                }
                """;
        assertEquals(1, count(new SwitchSingleClauseChecker(), src));
    }

    @Test
    void switchWithTwoClausesIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        case 2:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new SwitchSingleClauseChecker(), src));
    }

    @Test
    void switchWithoutDefaultIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                    }
                }
                """;
        assertEquals(1, count(new SwitchMissingDefaultChecker(), src));
    }

    @Test
    void switchWithDefaultIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        default:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new SwitchMissingDefaultChecker(), src));
    }

    @Test
    void caseInNestedBlockIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            if (x > 0) {
                                case 2:
                                    break;
                            }
                            break;
                    }
                }
                """;
        assertEquals(1, count(new CaseInNestedBlockChecker(), src));
    }

    @Test
    void caseInTheSwitchBodyIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        case 2:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new CaseInNestedBlockChecker(), src));
    }

    @Test
    void firstClauseFallingThroughIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            a();
                        case 2:
                            b();
                            break;
                        default:
                            c();
                            break;
                    }
                }
                void a();
                void b();
                void c();
                """;
        assertEquals(1, count(new SwitchFallthroughChecker(), src));
    }

    @Test
    void clauseThatReturnsInsteadOfBreakingIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            return;
                        case 2:
                            b();
                            break;
                    }
                }
                void b();
                """;
        assertEquals(0, count(new SwitchFallthroughChecker(), src));
    }

    @Test
    void switchWithStatementsButNoClauseIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        a();
                        b();
                    }
                }
                void a();
                void b();
                """;
        assertEquals(1, count(new EmptySwitchChecker(), src));
    }

    @Test
    void switchWithOnlyADefaultIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        default:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new EmptySwitchChecker(), src));
    }

    @Test
    void defaultInTheMiddleOfFourClausesIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        case 2:
                            break;
                        default:
                            break;
                        case 3:
                            break;
                    }
                }
                """;
        assertEquals(1, count(new DefaultNotFirstOrLastChecker(), src));
    }

    @Test
    void defaultAtTheBeginningIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        default:
                            break;
                        case 1:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new DefaultNotFirstOrLastChecker(), src));
    }

    @Test
    void switchWithOnlyADefaultClauseIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        default:
                            break;
                    }
                }
                """;
        assertEquals(1, count(new SwitchSingleClauseChecker(), src));
    }

    @Test
    void switchWithThreeClausesIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        case 2:
                            break;
                        case 3:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new SwitchSingleClauseChecker(), src));
    }

    @Test
    void switchWithTwoCasesAndNoDefaultIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        case 2:
                            break;
                    }
                }
                """;
        assertEquals(1, count(new SwitchMissingDefaultChecker(), src));
    }

    @Test
    void switchWithADefaultInTheMiddleIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        default:
                            break;
                        case 1:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new SwitchMissingDefaultChecker(), src));
    }

    @Test
    void caseLabelInANestedLoopIsReported() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            while (x > 0) {
                                case 2:
                                    break;
                            }
                            break;
                    }
                }
                """;
        assertEquals(1, count(new CaseInNestedBlockChecker(), src));
    }

    @Test
    void caseLabelOfANestedSwitchIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            switch (x) {
                                case 2:
                                    break;
                            }
                            break;
                    }
                }
                """;
        assertEquals(0, count(new CaseInNestedBlockChecker(), src));
    }

    // ─────────────────────── loops ───────────────────────

    @Test
    void forInitDeclarationIsReported() {
        String src = """
                void f() {
                    for (int i = 0; i < 3; i++) { }
                }
                """;
        assertEquals(1, count(new ForInitDeclarationChecker(), src));
    }

    @Test
    void forInitAssignmentIsAccepted() {
        String src = """
                void f() {
                    int i = 0;
                    for (i = 0; i < 3; i++) { }
                }
                """;
        assertEquals(0, count(new ForInitDeclarationChecker(), src));
    }

    @Test
    void rangeBasedForIsReported() {
        String src = """
                struct Range { int *first; int *last; };
                void f(Range &r) {
                    for (int x : r) { }
                }
                """;
        assertEquals(1, count(new RangeBasedForChecker(), src));
    }

    @Test
    void plainForIsAccepted() {
        String src = """
                void f(int n) {
                    for (int i = 0; i < n; i++) { }
                }
                """;
        assertEquals(0, count(new RangeBasedForChecker(), src));
    }

    @Test
    void infiniteWhileIsReported() {
        String src = """
                void f() {
                    while (true) {
                        g();
                    }
                }
                void g();
                """;
        assertEquals(1, count(new InfiniteWhileChecker(), src));
    }

    @Test
    void whileWithAConditionIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        g();
                    }
                }
                void g();
                """;
        assertEquals(0, count(new InfiniteWhileChecker(), src));
    }

    @Test
    void continueStatementIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        continue;
                    }
                }
                """;
        assertEquals(1, count(new ContinueStatementChecker(), src));
    }

    @Test
    void loopWithoutContinueIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        a = a - 1;
                    }
                }
                """;
        assertEquals(0, count(new ContinueStatementChecker(), src));
    }

    @Test
    void breakOutsideALoopIsReported() {
        String src = """
                void f() {
                    break;
                }
                """;
        assertEquals(1, count(new BreakOutsideLoopChecker(), src));
    }

    @Test
    void breakInsideALoopIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        break;
                    }
                }
                """;
        assertEquals(0, count(new BreakOutsideLoopChecker(), src));
    }

    @Test
    void breakWithAValueIsReported() {
        String src = """
                void f() {
                    for (;;) {
                        break 5;
                    }
                }
                """;
        assertEquals(1, count(new BreakWithValueChecker(), src));
    }

    @Test
    void breakWithoutAValueIsAccepted() {
        String src = """
                void f() {
                    for (;;) {
                        break;
                    }
                }
                """;
        assertEquals(0, count(new BreakWithValueChecker(), src));
    }

    @Test
    void multipleBreaksInALoopAreReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        if (a == 1) {
                            break;
                        }
                        if (a == 2) {
                            break;
                        }
                    }
                }
                """;
        assertEquals(1, count(new MultipleBreakInLoopChecker(), src));
    }

    @Test
    void oneBreakInALoopIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        break;
                    }
                }
                """;
        assertEquals(0, count(new MultipleBreakInLoopChecker(), src));
    }

    @Test
    void equalityOnFloatingValuesIsReported() {
        // The clause is about a direct equality comparison on floating values:
        // the literal 0.0 makes the comparison a floating one, and two
        // floating values that stand for the same quantity are rarely equal.
        String src = """
                bool is_zero(double x) {
                    return x == 0.0;
                }
                """;
        assertEquals(1, count(new LoopFloatingCounterChecker(), src));
    }

    @Test
    void equalityOnIntegersIsAccepted() {
        // The same shape, but on integers: an equality between two integers
        // is exact, so there is nothing to report.
        String src = """
                bool same(int a, int b) {
                    return a == b;
                }
                """;
        assertEquals(0, count(new LoopFloatingCounterChecker(), src));
    }

    @Test
    void constantConditionInAnIfIsReported() {
        // The controlling expression reads nothing but a constant, so the
        // branch is decided before the program runs.
        String src = """
                constexpr int LIMIT = 100;
                int clamp(int x) {
                    if (LIMIT > 0) {
                        return x;
                    }
                    return -x;
                }
                """;
        assertEquals(1, count(new InvariantControllingExpressionChecker(), src));
    }

    @Test
    void conditionOnAVariableIsAccepted() {
        // The same shape, but the condition reads a parameter, so the
        // decision is not made before the program runs.
        String src = """
                int step(int n) {
                    if (n > 0) {
                        return n;
                    }
                    return 0;
                }
                """;
        assertEquals(0, count(new InvariantControllingExpressionChecker(), src));
    }

    @Test
    void nonBooleanControllingExpressionIsReported() {
        String src = """
                void f(int a) {
                    if (a) {
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new NonBooleanControllingExpressionChecker(), src));
    }

    @Test
    void booleanControllingExpressionIsAccepted() {
        String src = """
                void f(bool a) {
                    if (a) {
                        a = false;
                    }
                }
                """;
        assertEquals(0, count(new NonBooleanControllingExpressionChecker(), src));
    }

    @Test
    void nullStatementAsLoopBodyIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0)
                        ;
                }
                """;
        assertEquals(1, count(new NullStatementChecker(), src));
    }

    @Test
    void nullStatementOutsideALoopIsAccepted() {
        String src = """
                void f(int a) {
                    ;
                }
                """;
        assertEquals(0, count(new NullStatementChecker(), src));
    }

    @Test
    void nestedForWithADeclarationIsReported() {
        String src = """
                void f(int n) {
                    for (int i = 0; i < n; i++) {
                        for (int j = 0; j < n; j++) { }
                    }
                }
                """;
        assertEquals(2, count(new ForInitDeclarationChecker(), src));
    }

    @Test
    void forWithAnEmptyInitClauseIsAccepted() {
        String src = """
                void f(int n) {
                    int i = 0;
                    for (; i < n; i++) { }
                }
                """;
        assertEquals(0, count(new ForInitDeclarationChecker(), src));
    }

    @Test
    void twoRangeBasedForLoopsAreReported() {
        String src = """
                struct Range { int *first; int *last; };
                void f(Range &r) {
                    for (int x : r) { }
                    for (int y : r) { }
                }
                """;
        assertEquals(2, count(new RangeBasedForChecker(), src));
    }

    @Test
    void forOverThePointersOfTheRangeIsAccepted() {
        String src = """
                struct Range { int *first; int *last; };
                void f(Range &r) {
                    for (int *p = r.first; p != r.last; ++p) { }
                }
                """;
        assertEquals(0, count(new RangeBasedForChecker(), src));
    }

    @Test
    void whileWithTheConstantOneIsReported() {
        String src = """
                void f() {
                    while (1) {
                        g();
                    }
                }
                void g();
                """;
        assertEquals(1, count(new InfiniteWhileChecker(), src));
    }

    @Test
    void whileTrueWithABreakIsAccepted() {
        String src = """
                void f(int a) {
                    while (true) {
                        if (a > 0) {
                            break;
                        }
                    }
                }
                """;
        assertEquals(0, count(new InfiniteWhileChecker(), src));
    }

    @Test
    void continueInAForLoopIsReported() {
        String src = """
                void f(int a) {
                    for (int i = 0; i < 3; i++) {
                        continue;
                    }
                }
                """;
        assertEquals(1, count(new ContinueStatementChecker(), src));
    }

    @Test
    void forLoopWithABreakIsAccepted() {
        String src = """
                void f(int a) {
                    for (int i = 0; i < 3; i++) {
                        break;
                    }
                }
                """;
        assertEquals(0, count(new ContinueStatementChecker(), src));
    }

    @Test
    void breakInsideAnIfIsReported() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        break;
                    }
                }
                """;
        assertEquals(1, count(new BreakOutsideLoopChecker(), src));
    }

    @Test
    void breakInsideASwitchIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        default:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new BreakOutsideLoopChecker(), src));
    }

    @Test
    void breakWithAVariableIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        break a;
                    }
                }
                """;
        assertEquals(1, count(new BreakWithValueChecker(), src));
    }

    @Test
    void breakWithoutAValueInASwitchIsAccepted() {
        String src = """
                void f(int x) {
                    switch (x) {
                        case 1:
                            break;
                        default:
                            break;
                    }
                }
                """;
        assertEquals(0, count(new BreakWithValueChecker(), src));
    }

    @Test
    void forLoopWithTwoBreaksIsReported() {
        String src = """
                void f(int a) {
                    for (int i = 0; i < 3; i++) {
                        if (a == 1) {
                            break;
                        }
                        if (a == 2) {
                            break;
                        }
                    }
                }
                """;
        assertEquals(1, count(new MultipleBreakInLoopChecker(), src));
    }

    @Test
    void loopWithABreakInANestedSwitchIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        switch (a) {
                            case 1:
                                break;
                            default:
                                break;
                        }
                        break;
                    }
                }
                """;
        assertEquals(0, count(new MultipleBreakInLoopChecker(), src));
    }

    @Test
    void inequalityBetweenFloatingVariablesIsReported() {
        // The other shape of the same weakness: two floating values compared
        // for inequality, where the rounding of the operands decides the
        // answer.
        String src = """
                bool same(float a, float b) {
                    return a != b;
                }
                """;
        assertEquals(1, count(new LoopFloatingCounterChecker(), src));
    }

    @Test
    void relationalComparisonOnFloatingValuesIsAccepted() {
        // The same values, but compared with a tolerance instead of for
        // equality: the comparison itself is sound.
        String src = """
                bool close(double a, double b, double eps) {
                    return a < b + eps;
                }
                """;
        assertEquals(0, count(new LoopFloatingCounterChecker(), src));
    }

    @Test
    void constantConditionInALoopWithoutABreakIsReported() {
        // The condition is a constant and the body cannot leave the loop, so
        // the loop never ends.
        String src = """
                void spin() {
                    while (true) {
                        work();
                    }
                }
                void work();
                """;
        assertEquals(1, count(new InvariantControllingExpressionChecker(), src));
    }

    @Test
    void constantConditionInALoopWithABreakIsAccepted() {
        // The same constant condition, but the body breaks out of the loop:
        // the break is an exit of its own.
        String src = """
                void countdown(int n) {
                    while (true) {
                        if (n <= 0) break;
                        --n;
                    }
                }
                """;
        assertEquals(0, count(new InvariantControllingExpressionChecker(), src));
    }

    @Test
    void nonBooleanWhileConditionIsReported() {
        String src = """
                void f(int a) {
                    while (a) {
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new NonBooleanControllingExpressionChecker(), src));
    }

    @Test
    void booleanWhileConditionIsAccepted() {
        String src = """
                void f(bool a) {
                    while (a) {
                        a = false;
                    }
                }
                """;
        assertEquals(0, count(new NonBooleanControllingExpressionChecker(), src));
    }

    @Test
    void nullStatementAsAForBodyIsReported() {
        String src = """
                void f(int a) {
                    for (int i = 0; i < 3; i++)
                        ;
                }
                """;
        assertEquals(1, count(new NullStatementChecker(), src));
    }

    @Test
    void nullStatementInsideALoopBlockIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        ;
                    }
                }
                """;
        assertEquals(0, count(new NullStatementChecker(), src));
    }

    // ─────────────────────── functions and jumps ───────────────────────

    @Test
    void returnInVoidFunctionIsReported() {
        String src = """
                void f() {
                    return 1;
                }
                """;
        assertEquals(1, count(new ReturnInVoidFunctionChecker(), src));
    }

    @Test
    void plainReturnInVoidFunctionIsAccepted() {
        String src = """
                void f() {
                    return;
                }
                """;
        assertEquals(0, count(new ReturnInVoidFunctionChecker(), src));
    }

    @Test
    void missingReturnIsReported() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        return 1;
                    }
                }
                """;
        assertEquals(1, count(new MissingReturnChecker(), src));
    }

    @Test
    void returnOnEveryPathIsAccepted() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        return 1;
                    }
                    return 0;
                }
                """;
        assertEquals(0, count(new MissingReturnChecker(), src));
    }

    @Test
    void gotoStatementIsReported() {
        String src = """
                void f(int a) {
                    goto done;
                done:
                    a = 1;
                }
                """;
        assertEquals(1, count(new GotoStatementChecker(), src));
    }

    @Test
    void functionWithoutGotoIsAccepted() {
        String src = """
                void f(int a) {
                    a = 1;
                }
                """;
        assertEquals(0, count(new GotoStatementChecker(), src));
    }

    @Test
    void backwardGotoIsReported() {
        String src = """
                void f(int a) {
                again:
                    a = a - 1;
                    if (a > 0) {
                        goto again;
                    }
                }
                """;
        assertEquals(1, count(new BackwardGotoChecker(), src));
    }

    @Test
    void forwardGotoIsAccepted() {
        String src = """
                void f(int a) {
                    goto done;
                done:
                    a = 1;
                }
                """;
        assertEquals(0, count(new BackwardGotoChecker(), src));
    }

    @Test
    void gotoIntoABlockIsReported() {
        String src = """
                void f(int a) {
                    goto inner;
                    {
                    inner:
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new GotoIntoBlockChecker(), src));
    }

    @Test
    void gotoInsideTheSameBlockIsAccepted() {
        String src = """
                void f(int a) {
                    goto done;
                done:
                    a = 1;
                }
                """;
        assertEquals(0, count(new GotoIntoBlockChecker(), src));
    }

    @Test
    void singlePointOfExitIsReported() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        return 1;
                    }
                    return 2;
                }
                """;
        assertEquals(1, count(new SinglePointOfExitChecker(), src));
    }

    @Test
    void oneExitPointIsAccepted() {
        String src = """
                int f(int a) {
                    int r = 0;
                    if (a > 0) {
                        r = 1;
                    }
                    return r;
                }
                """;
        assertEquals(0, count(new SinglePointOfExitChecker(), src));
    }

    @Test
    void returnWithACallResultInAVoidFunctionIsReported() {
        String src = """
                void f() {
                    return g();
                }
                int g();
                """;
        assertEquals(1, count(new ReturnInVoidFunctionChecker(), src));
    }

    @Test
    void plainReturnInANestedBlockIsAccepted() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        return;
                    }
                }
                """;
        assertEquals(0, count(new ReturnInVoidFunctionChecker(), src));
    }

    @Test
    void functionThatEndsWithALabelAndAReturnIsAccepted() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        goto done;
                    }
                done:
                    return 1;
                }
                """;
        assertEquals(0, count(new MissingReturnChecker(), src));
    }

    @Test
    void gotoInsideALoopIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        goto done;
                    }
                done:
                    a = 1;
                }
                """;
        assertEquals(1, count(new GotoStatementChecker(), src));
    }

    @Test
    void labelWithoutAGotoIsAccepted() {
        String src = """
                void f(int a) {
                done:
                    a = 1;
                }
                """;
        assertEquals(0, count(new GotoStatementChecker(), src));
    }

    @Test
    void gotoBackToALabelOfAnOuterBlockIsReported() {
        String src = """
                void f(int a) {
                again:
                    while (a > 0) {
                        goto again;
                    }
                }
                """;
        assertEquals(1, count(new BackwardGotoChecker(), src));
    }

    @Test
    void gotoForwardOutOfANestedBlockIsAccepted() {
        String src = """
                void f(int a) {
                    {
                        goto done;
                    }
                done:
                    a = 1;
                }
                """;
        assertEquals(0, count(new BackwardGotoChecker(), src));
    }

    @Test
    void gotoFromAnIfIntoABlockIsReported() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        goto inner;
                    }
                    {
                    inner:
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new GotoIntoBlockChecker(), src));
    }

    @Test
    void gotoThatStaysInsideItsBlockIsAccepted() {
        String src = """
                void f(int a) {
                    {
                        goto done;
                    done:
                        a = 1;
                    }
                }
                """;
        assertEquals(0, count(new GotoIntoBlockChecker(), src));
    }

    @Test
    void functionWithThreeReturnsIsReported() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        return 1;
                    }
                    if (a < 0) {
                        return 2;
                    }
                    return 3;
                }
                """;
        assertEquals(1, count(new SinglePointOfExitChecker(), src));
    }

    @Test
    void functionWithOneReturnAfterALoopIsAccepted() {
        String src = """
                int f(int a) {
                    while (a > 0) {
                        a = a - 1;
                    }
                    return a;
                }
                """;
        assertEquals(0, count(new SinglePointOfExitChecker(), src));
    }

    // ─────────────────────── if statements ───────────────────────

    @Test
    void elseAfterReturnIsReported() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        return 1;
                    } else {
                        return 2;
                    }
                }
                """;
        assertEquals(1, count(new ElseAfterReturnChecker(), src));
    }

    @Test
    void ifWithoutReturnIsAccepted() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        a = 1;
                    } else {
                        a = 2;
                    }
                    return a;
                }
                """;
        assertEquals(0, count(new ElseAfterReturnChecker(), src));
    }

    @Test
    void ifWithoutElseIsReported() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a = 1;
                    }
                }
                """;
        assertEquals(1, count(new IfWithoutElseChecker(), src));
    }

    @Test
    void ifWithElseIsAccepted() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a = 1;
                    } else {
                        a = 2;
                    }
                }
                """;
        assertEquals(0, count(new IfWithoutElseChecker(), src));
    }

    @Test
    void emptyElseBranchIsReported() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a = 1;
                    } else {
                    }
                }
                """;
        assertEquals(1, count(new EmptyElseBranchChecker(), src));
    }

    @Test
    void elseBranchWithAStatementIsAccepted() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a = 1;
                    } else {
                        a = 2;
                    }
                }
                """;
        assertEquals(0, count(new EmptyElseBranchChecker(), src));
    }

    @Test
    void danglingElseIsReported() {
        String src = """
                void f(int a, int b) {
                    if (a > 0)
                        if (b > 0)
                            a = 1;
                        else
                            a = 2;
                }
                """;
        assertEquals(1, count(new DanglingElseChecker(), src));
    }

    @Test
    void bracedNestedIfIsAccepted() {
        String src = """
                void f(int a, int b) {
                    if (a > 0) {
                        if (b > 0) {
                            a = 1;
                        } else {
                            a = 2;
                        }
                    }
                }
                """;
        assertEquals(0, count(new DanglingElseChecker(), src));
    }

    @Test
    void bodyThatIsNotACompoundStatementIsReported() {
        String src = """
                void f(int a) {
                    if (a > 0)
                        a = 1;
                }
                """;
        assertEquals(1, count(new CompoundStatementBodyChecker(), src));
    }

    @Test
    void bodyThatIsACompoundStatementIsAccepted() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a = 1;
                    }
                }
                """;
        assertEquals(0, count(new CompoundStatementBodyChecker(), src));
    }

    @Test
    void elseAfterAnUnbracedReturnIsReported() {
        String src = """
                int f(int a) {
                    if (a > 0)
                        return 1;
                    else
                        return 2;
                }
                """;
        assertEquals(1, count(new ElseAfterReturnChecker(), src));
    }

    @Test
    void elseAfterANonReturningBranchIsAccepted() {
        String src = """
                int f(int a) {
                    if (a > 0) {
                        a = 1;
                    } else {
                        return 2;
                    }
                    return a;
                }
                """;
        assertEquals(0, count(new ElseAfterReturnChecker(), src));
    }

    @Test
    void ifInsideALoopWithoutElseIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        if (a > 1) {
                            a = 1;
                        }
                        a = a - 1;
                    }
                }
                """;
        assertEquals(1, count(new IfWithoutElseChecker(), src));
    }

    @Test
    void ifInsideALoopWithElseIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        if (a > 1) {
                            a = 1;
                        } else {
                            a = 2;
                        }
                        a = a - 1;
                    }
                }
                """;
        assertEquals(0, count(new IfWithoutElseChecker(), src));
    }

    @Test
    void elseBranchWithOnlyANullStatementIsReported() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a = 1;
                    } else {
                        ;
                    }
                }
                """;
        assertEquals(1, count(new EmptyElseBranchChecker(), src));
    }

    @Test
    void elseChainWithStatementsIsAccepted() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a = 1;
                    } else if (a < 0) {
                        a = 2;
                    } else {
                        a = 3;
                    }
                }
                """;
        assertEquals(0, count(new EmptyElseBranchChecker(), src));
    }

    @Test
    void danglingElseWithABracedInnerThenBranchIsReported() {
        String src = """
                void f(int a, int b) {
                    if (a > 0)
                        if (b > 0) {
                            a = 1;
                        } else {
                            a = 2;
                        }
                }
                """;
        assertEquals(1, count(new DanglingElseChecker(), src));
    }

    @Test
    void bracedOuterIfKeepsTheElseInItsPlace() {
        String src = """
                void f(int a, int b) {
                    if (a > 0) {
                        if (b > 0)
                            a = 1;
                        else
                            a = 2;
                    }
                }
                """;
        assertEquals(0, count(new DanglingElseChecker(), src));
    }

    @Test
    void loopBodyThatIsNotACompoundStatementIsReported() {
        String src = """
                void f(int a) {
                    while (a > 0)
                        a = a - 1;
                }
                """;
        assertEquals(1, count(new CompoundStatementBodyChecker(), src));
    }

    @Test
    void loopBodyThatIsACompoundStatementIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        a = a - 1;
                    }
                }
                """;
        assertEquals(0, count(new CompoundStatementBodyChecker(), src));
    }

    // ─────────────────────── expressions ───────────────────────

    @Test
    void assignmentInAConditionIsReported() {
        String src = """
                void f(int a) {
                    if (a = 1) {
                    }
                }
                """;
        assertEquals(1, count(new AssignmentInConditionChecker(), src));
    }

    @Test
    void comparisonInAConditionIsAccepted() {
        String src = """
                void f(int a) {
                    if (a == 1) {
                    }
                }
                """;
        assertEquals(0, count(new AssignmentInConditionChecker(), src));
    }

    @Test
    void incrementInAConditionIsReported() {
        String src = """
                void f(int a) {
                    while (a++) {
                    }
                }
                """;
        assertEquals(1, count(new IncrementInConditionChecker(), src));
    }

    @Test
    void incrementInTheBodyIsAccepted() {
        String src = """
                void f(int a) {
                    while (a > 0) {
                        a--;
                    }
                }
                """;
        assertEquals(0, count(new IncrementInConditionChecker(), src));
    }

    @Test
    void commaOperatorIsReported() {
        String src = """
                void f(int a, int b) {
                    int x = (a, b);
                    (void)x;
                }
                """;
        assertEquals(1, count(new CommaOperatorChecker(), src));
    }

    @Test
    void additionIsAccepted() {
        String src = """
                void f(int a, int b) {
                    int x = a + b;
                    (void)x;
                }
                """;
        assertEquals(0, count(new CommaOperatorChecker(), src));
    }

    @Test
    void logicalAndBetweenBooleansIsReported() {
        String src = """
                void f(bool a, bool b) {
                    if (a && b) {
                    }
                }
                """;
        assertEquals(1, count(new RedundantLogicalAndChecker(), src));
    }

    @Test
    void logicalAndBetweenIntegersIsAccepted() {
        String src = """
                void f(int a, int b) {
                    if (a && b) {
                    }
                }
                """;
        assertEquals(0, count(new RedundantLogicalAndChecker(), src));
    }

    @Test
    void mixedPrecedenceWithoutParenthesesIsReported() {
        // The clause asks for the precedence to be explicit: here a sum and
        // a product share one expression and nothing says how they group.
        String src = """
                int f(int a, int b, int c) {
                    return a + b * c;
                }
                """;
        assertEquals(1, count(new RedundantParenthesesChecker(), src));
    }

    @Test
    void expressionOfOnePrecedenceIsAccepted() {
        // The same shape, but every operator binds alike, so there is
        // nothing to make explicit.
        String src = """
                int f(int a, int b, int c) {
                    return a + b + c;
                }
                """;
        assertEquals(0, count(new RedundantParenthesesChecker(), src));
    }

    @Test
    void assignmentInAWhileConditionIsReported() {
        String src = """
                void f(int a) {
                    while (a = 1) {
                    }
                }
                """;
        assertEquals(1, count(new AssignmentInConditionChecker(), src));
    }

    @Test
    void comparisonInAWhileConditionIsAccepted() {
        String src = """
                void f(int a) {
                    while (a == 1) {
                    }
                }
                """;
        assertEquals(0, count(new AssignmentInConditionChecker(), src));
    }

    @Test
    void decrementInAnIfConditionIsReported() {
        String src = """
                void f(int a) {
                    if (a--) {
                    }
                }
                """;
        assertEquals(1, count(new IncrementInConditionChecker(), src));
    }

    @Test
    void decrementInTheBodyOfAnIfIsAccepted() {
        String src = """
                void f(int a) {
                    if (a > 0) {
                        a--;
                    }
                }
                """;
        assertEquals(0, count(new IncrementInConditionChecker(), src));
    }

    @Test
    void commaOperatorInAReturnIsReported() {
        String src = """
                int f(int a, int b) {
                    return (a, b);
                }
                """;
        assertEquals(1, count(new CommaOperatorChecker(), src));
    }

    @Test
    void twoArgumentsAreNotTheCommaOperator() {
        String src = """
                void f(int a, int b) {
                    g(a, b);
                }
                void g(int, int);
                """;
        assertEquals(0, count(new CommaOperatorChecker(), src));
    }

    @Test
    void logicalAndBetweenABooleanAndAComparisonIsReported() {
        String src = """
                void f(bool a, int b) {
                    if (a && b > 0) {
                    }
                }
                """;
        assertEquals(1, count(new RedundantLogicalAndChecker(), src));
    }

    @Test
    void logicalAndBetweenABooleanAndAnIntegerIsAccepted() {
        String src = """
                void f(bool a, int b) {
                    if (a && b) {
                    }
                }
                """;
        assertEquals(0, count(new RedundantLogicalAndChecker(), src));
    }

    @Test
    void mixedLogicalPrecedenceWithoutParenthesesIsReported() {
        // The other shape of the same weakness: the operators of another
        // family, and the tighter binding one on the other side.
        String src = """
                bool f(bool a, bool b, bool c) {
                    return a && b || c;
                }
                """;
        assertEquals(1, count(new RedundantParenthesesChecker(), src));
    }

    @Test
    void parenthesizedPrecedenceIsAccepted() {
        // The same shape, but the grouping is written down: the parentheses
        // make the precedence explicit.
        String src = """
                int f(int a, int b, int c) {
                    return (a + b) * c;
                }
                """;
        assertEquals(0, count(new RedundantParenthesesChecker(), src));
    }

    @Test
    void findingsCarryTheRuleId() {
        String src = """
                void f() {
                    break;
                }
                """;
        assertEquals("break-outside-loop",
                run(new BreakOutsideLoopChecker(), src).get(0).ruleId());
    }

    /** The findings of a run, in one readable line. */
    private static String messages(List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        for (Finding finding : findings) {
            sb.append("[").append(finding.ruleId()).append(": ")
                    .append(finding.message()).append("] ");
        }
        return sb.toString().trim();
    }
}
