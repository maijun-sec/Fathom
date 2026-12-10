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
    void floatingLoopCounterIsReported() {
        String src = """
                void f() {
                    for (double i = 0.0; i < 1.0; i += 0.1) {
                    }
                }
                """;
        assertEquals(1, count(new LoopFloatingCounterChecker(), src));
    }

    @Test
    void integerLoopCounterIsAccepted() {
        String src = """
                void f() {
                    for (int i = 0; i < 10; i++) {
                    }
                }
                """;
        assertEquals(0, count(new LoopFloatingCounterChecker(), src));
    }

    @Test
    void invariantControllingExpressionIsReported() {
        String src = """
                void f(int limit) {
                    int i = 0;
                    while (limit > 0) {
                        i = i + 1;
                    }
                }
                """;
        assertEquals(1, count(new InvariantControllingExpressionChecker(), src));
    }

    @Test
    void dependentControllingExpressionIsAccepted() {
        String src = """
                void f(int limit) {
                    int i = 0;
                    while (i < limit) {
                        i = i + 1;
                    }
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
    void redundantParenthesesAreReported() {
        String src = """
                void f(int a, int b) {
                    int x = (a + b);
                    (void)x;
                }
                """;
        assertEquals(1, count(new RedundantParenthesesChecker(), src));
    }

    @Test
    void neededParenthesesAreAccepted() {
        String src = """
                void f(int a, int b) {
                    int x = (a + b) * 2;
                    (void)x;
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
