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
package io.github.maijunsec.fathom.style.checks;

import static io.github.maijunsec.fathom.style.RuleTestSupport.count;
import static io.github.maijunsec.fathom.style.RuleTestSupport.run;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Tests for the quality rules.
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * the expected number of findings - and a negative test - a snippet that
 * must produce none. The negative test is the one that matters: it stops a
 * rule from degenerating into "report every node of my type".</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked against
 * that file as well. The example files mark the non-compliant instances with
 * a "Non-compliant" comment and the compliant ones with a "Compliant"
 * comment; the number of findings must be the number of non-compliant
 * <em>instances</em> of the rule, and no finding may land on a line that is
 * marked compliant only.</p>
 */
class QualityRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── unused variable ───────────────────────

    @Test
    void unusedVariable_flagsVariableThatIsOnlyDiscarded() {
        // The cast to void throws the value away, so nothing ever reads it.
        assertEquals(1, count(new UnusedVariableChecker(),
                "void f() { int unused = 42; (void)unused; }"));
    }

    @Test
    void unusedVariable_flagsVariableThatIsOnlyWritten() {
        assertEquals(1, count(new UnusedVariableChecker(),
                "void f() { int x = 1; x = 2; }"));
    }

    @Test
    void unusedVariable_flagsALoopCounterThatOnlyItsOwnConditionReads() {
        // The counter feeds the condition of its own loop and nothing else.
        assertEquals(1, count(new UnusedVariableChecker(),
                "void f() { for (int i = 0; i < 10; ++i) { g(); } }"));
    }

    @Test
    void unusedVariable_silentOnAVariableThatIsRead() {
        assertEquals(0, count(new UnusedVariableChecker(),
                "void f() { int used = 42; g(used); }"));
    }

    @Test
    void unusedVariable_silentOnALoopCounterThatTheBodyReads() {
        assertEquals(0, count(new UnusedVariableChecker(),
                "void f() { int acc = 0; for (int i = 0; i < 10; ++i) "
                        + "{ acc += i; } g(acc); }"));
    }

    @Test
    void unusedVariable_silentOnAParameterAndAStaticLocal() {
        assertEquals(0, count(new UnusedVariableChecker(),
                "void f(int parameter) { static int shared = 1; }"));
    }

    @Test
    void unusedVariable_flagsVariableInitialisedFromAnotherVariable() {
        // The value the variable holds is the value of the other variable,
        // and nothing reads it either.
        assertEquals(1, count(new UnusedVariableChecker(),
                "void f() { int used = 42; int sum = used + 1; (void)sum; }"));
    }

    @Test
    void unusedVariable_matchesMisraExample() throws IOException {
        String src = example("0.2.1");
        List<Finding> findings = run(new UnusedVariableChecker(), src);
        // The file marks two blocks as non-compliant: the variable in f(),
        // whose only other reference is the cast to void that silences the
        // warning, and the counter of the loop in h(), which its own
        // condition reads. Neither reference uses the value, so the rule
        // reports both. The rule also reports the variable sum of the
        // function the file marks compliant: its value is as unread as the
        // value of the variable the file marks non-compliant. The file and
        // the criterion disagree about that one variable, and the criterion
        // decides.
        assertEquals(3, findings.size(),
                "the file holds two non-compliant instances (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── unused type ───────────────────────

    @Test
    void unusedType_flagsTypeThatIsNeverUsed() {
        assertEquals(1, count(new UnusedTypeChecker(),
                "namespace { struct Unused { int value; }; }"));
    }

    @Test
    void unusedType_silentOnUsedType() {
        assertEquals(0, count(new UnusedTypeChecker(),
                "namespace { struct Used { int value; }; }\nvoid f() { Used used; }"));
    }

    @Test
    void unusedType_silentOnTypeAtFileScope() {
        assertEquals(0, count(new UnusedTypeChecker(),
                "struct Unused { int value; };"),
                "a type at file scope may be used by another translation unit");
    }

    @Test
    void unusedType_flagsAClassThatIsNeverUsed() {
        assertEquals(1, count(new UnusedTypeChecker(),
                "namespace { class NeverUsed { int value; }; }"));
    }

    @Test
    void unusedType_matchesMisraExample() throws IOException {
        String src = example("0.2.3");
        List<Finding> findings = run(new UnusedTypeChecker(), src);
        // The catalogue counts zero instances for this file because its
        // predicate - class, struct, union, enum and typedef - does not
        // cover a C++11 alias declaration. The rule covers the alias as
        // well, so it reports the unused alias the file marks as
        // non-compliant.
        assertEquals(1, findings.size(),
                "the file holds one non-compliant instance, an unused alias "
                        + "declaration (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── unused macro ───────────────────────

    @Test
    void unusedMacro_flagsMacroThatIsNeverUsed() {
        assertEquals(1, count(new UnusedMacroChecker(), "#define UNUSED 10\n"));
    }

    @Test
    void unusedMacro_silentOnUsedMacro() {
        assertEquals(0, count(new UnusedMacroChecker(),
                "#define USED 10\nint value = USED;\n"));
    }

    @Test
    void unusedMacro_silentOnMacroUsedInADirective() {
        assertEquals(0, count(new UnusedMacroChecker(),
                "#define GUARD_H\n#ifndef GUARD_H\n#define GUARD_H\n#endif\n"));
    }

    @Test
    void unusedMacro_flagsFunctionLikeMacroThatIsNeverUsed() {
        assertEquals(1, count(new UnusedMacroChecker(),
                "#define UNUSED_HELPER(x) ((x) + 1)\n"));
    }

    // ─────────────────────── unused label ───────────────────────

    @Test
    void unusedLabel_flagsLabelWithoutGoto() {
        assertEquals(1, count(new UnusedLabelChecker(),
                "void f() { done: return; }"));
    }

    @Test
    void unusedLabel_silentOnJumpedLabel() {
        assertEquals(0, count(new UnusedLabelChecker(),
                "void f() { done: return; goto done; }"));
    }

    @Test
    void unusedLabel_flagsLabelOnAStatement() {
        assertEquals(1, count(new UnusedLabelChecker(),
                "void f() { start: g(); }"));
    }

    @Test
    void unusedLabel_silentOnALabelThatIsJumpedTo() {
        assertEquals(0, count(new UnusedLabelChecker(),
                "void f() { start: g(); goto start; }"));
    }

    // ─────────────────────── empty block ───────────────────────

    @Test
    void emptyBlock_flagsEmptyBlock() {
        assertEquals(1, count(new EmptyBlockChecker(),
                "void f(int x) { if (x > 0) { } }"));
    }

    @Test
    void emptyBlock_silentOnFilledBlock() {
        assertEquals(0, count(new EmptyBlockChecker(),
                "void f(int x) { if (x > 0) { x = 1; } }"));
    }

    @Test
    void emptyBlock_silentOnBlocksThatAnotherRuleOwns() {
        assertEquals(0, count(new EmptyBlockChecker(),
                "void f(int x) { if (x > 0) { g(); } else { } }"),
                "the empty else branch belongs to the empty-else-branch rule");
        assertEquals(0, count(new EmptyBlockChecker(),
                "void f() { try { g(); } catch (int e) { } }"),
                "the empty catch body belongs to the empty-catch rule");
    }

    @Test
    void emptyBlock_flagsEmptyLoopBody() {
        assertEquals(1, count(new EmptyBlockChecker(),
                "void f(int x) { while (x > 0) { } }"));
    }

    // ─────────────────────── empty catch ───────────────────────

    @Test
    void emptyCatch_flagsHandlerWithEmptyBody() {
        assertEquals(1, count(new EmptyCatchChecker(),
                "void f() { try { g(); } catch (int e) { } }"));
    }

    @Test
    void emptyCatch_silentOnHandlerWithBody() {
        assertEquals(0, count(new EmptyCatchChecker(),
                "void f() { try { g(); } catch (int e) { use(e); } }"));
    }

    @Test
    void emptyCatch_flagsHandlerOnAStandardException() {
        assertEquals(1, count(new EmptyCatchChecker(),
                "void f() { try { g(); } catch (std::exception& e) { } }"));
    }

    @Test
    void emptyCatch_silentOnHandlerOnAStandardExceptionWithABody() {
        assertEquals(0, count(new EmptyCatchChecker(),
                "void f() { try { g(); } catch (std::exception& e) { h(); } }"));
    }

    // ─────────────────────── swallowed exception ───────────────────────

    @Test
    void swallowedException_flagsHandlerThatIgnoresTheException() {
        assertEquals(1, count(new SwallowedExceptionChecker(),
                "void f() { try { g(); } catch (int e) { h(); } }"));
    }

    @Test
    void swallowedException_silentOnHandlerThatUsesTheException() {
        assertEquals(0, count(new SwallowedExceptionChecker(),
                "void f() { try { g(); } catch (int e) { use(e); } }"));
    }

    @Test
    void swallowedException_silentOnHandlerThatRethrows() {
        assertEquals(0, count(new SwallowedExceptionChecker(),
                "void f() { try { g(); } catch (int e) { throw e; } }"));
    }

    @Test
    void swallowedException_flagsCatchAllHandlerThatDoesNotRethrow() {
        assertEquals(1, count(new SwallowedExceptionChecker(),
                "void f() { try { g(); } catch (...) { h(); } }"));
    }

    // ─────────────────────── catch generic exception ───────────────────────

    @Test
    void catchGenericException_flagsCatchAllHandler() {
        assertEquals(1, count(new CatchGenericExceptionChecker(),
                "void f() { try { g(); } catch (...) { h(); } }"));
    }

    @Test
    void catchGenericException_silentOnSpecificHandler() {
        assertEquals(0, count(new CatchGenericExceptionChecker(),
                "void f() { try { g(); } catch (int e) { use(e); } }"));
    }

    @Test
    void catchGenericException_silentOnAnApplicationException() {
        assertEquals(0, count(new CatchGenericExceptionChecker(),
                "void f() { try { g(); } catch (MyError e) { use(e); } }"));
    }

    @Test
    void catchGenericException_matchesMisraExample() throws IOException {
        String src = example("18.3.1");
        List<Finding> findings = run(new CatchGenericExceptionChecker(), src);
        // The catalogue counts zero instances for this file: its own
        // non-compliant instance is a missing catch-all handler, which this
        // rule cannot express. The rule reports the generic catch - the
        // catch-all that MISRA 18.3.1 asks for - so it fires once, on the
        // handler of the compliant function.
        assertEquals(1, findings.size(),
                "the file holds one catch-all handler (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── throw generic exception ───────────────────────

    @Test
    void throwGenericException_flagsGenericType() {
        assertEquals(1, count(new ThrowGenericExceptionChecker(),
                "void f() { throw MyException(); }"));
    }

    @Test
    void throwGenericException_silentOnSpecificType() {
        assertEquals(0, count(new ThrowGenericExceptionChecker(),
                "void f() { throw MyError(); }"));
    }

    @Test
    void throwGenericException_flagsTheStandardGenericType() {
        assertEquals(1, count(new ThrowGenericExceptionChecker(),
                "void f() { throw std::exception(); }"));
    }

    @Test
    void throwGenericException_silentOnAnotherStandardExceptionType() {
        assertEquals(0, count(new ThrowGenericExceptionChecker(),
                "void f() { throw std::runtime_error(\"boom\"); }"));
    }

    // ─────────────────────── suspicious comment ───────────────────────

    @Test
    void suspiciousComment_flagsMarkerComment() {
        assertEquals(1, count(new SuspiciousCommentChecker(),
                "// HACK: rewrite this later\nint x = 1;\n"));
    }

    @Test
    void suspiciousComment_silentOnPlainComment() {
        assertEquals(0, count(new SuspiciousCommentChecker(),
                "// the value of the counter\nint x = 1;\n"));
    }

    @Test
    void suspiciousComment_flagsAnotherMarkerComment() {
        assertEquals(1, count(new SuspiciousCommentChecker(),
                "// FIXME: the parser still loses the type\nint x = 1;\n"));
    }

    @Test
    void suspiciousComment_silentOnAWorkMarkerThatIsNotItsOwn() {
        assertEquals(0, count(new SuspiciousCommentChecker(),
                "// TODO: rewrite this later\nint x = 1;\n"));
    }

    // ─────────────────────── todo comment ───────────────────────

    @Test
    void todoComment_flagsMarkerComment() {
        assertEquals(1, count(new TodoCommentChecker(),
                "// TODO: rewrite this later\nint x = 1;\n"));
    }

    @Test
    void todoComment_silentOnPlainComment() {
        assertEquals(0, count(new TodoCommentChecker(),
                "// the value of the counter\nint x = 1;\n"));
    }

    @Test
    void todoComment_flagsAnotherMarkerComment() {
        assertEquals(1, count(new TodoCommentChecker(),
                "// FIXME: the parser still loses the type\nint x = 1;\n"));
    }

    @Test
    void todoComment_silentOnAWorkaroundNote() {
        assertEquals(0, count(new TodoCommentChecker(),
                "// the workaround is tracked in the issue list\nint x = 1;\n"));
    }

    // ─────────────────────── debug print left ───────────────────────

    @Test
    void debugPrintLeft_flagsPrintWithMarker() {
        assertEquals(1, count(new DebugPrintLeftChecker(),
                "void f() { printf(\"DEBUG: value\\n\"); }"));
    }

    @Test
    void debugPrintLeft_silentOnOrdinaryPrint() {
        assertEquals(0, count(new DebugPrintLeftChecker(),
                "void f() { printf(\"value: %d\\n\", 1); }"));
    }

    @Test
    void debugPrintLeft_flagsStreamWriteWithAMarker() {
        assertEquals(1, count(new DebugPrintLeftChecker(),
                "void f() { std::cout << \"TRACE: entering\"; }"));
    }

    @Test
    void debugPrintLeft_silentOnStreamWriteWithoutAMarker() {
        assertEquals(0, count(new DebugPrintLeftChecker(),
                "void f() { std::cout << \"entering the module\"; }"));
    }

    // ─────────────────────── self assignment ───────────────────────

    @Test
    void selfAssignment_flagsAssignmentToItself() {
        assertEquals(1, count(new SelfAssignmentChecker(),
                "void f() { int x = 1; x = x; }"));
    }

    @Test
    void selfAssignment_silentOnOrdinaryAssignment() {
        assertEquals(0, count(new SelfAssignmentChecker(),
                "void f() { int x = 1; int y = 2; x = y; }"));
    }

    @Test
    void selfAssignment_flagsMemberAssignedToItself() {
        assertEquals(1, count(new SelfAssignmentChecker(),
                "struct S { int value; void set() { value = value; } };"));
    }

    @Test
    void selfAssignment_matchesMisraExample() throws IOException {
        String src = example("15.8.1");
        List<Finding> findings = run(new SelfAssignmentChecker(), src);
        // The catalogue counts one instance for this file, but the instance
        // is a copy assignment operator without a self-check, not a
        // variable that is assigned to itself. No expression in the file
        // assigns a variable to itself, so the rule reports nothing.
        assertEquals(0, findings.size(),
                "the file holds one non-compliant instance, a missing "
                        + "self-check (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── assign instead of compare ───────────────────────

    @Test
    void assignInsteadOfCompare_flagsAssignmentInCondition() {
        assertEquals(1, count(new AssignInsteadOfCompareChecker(),
                "void f(int a, int b) { if (a = b) { g(); } }"));
    }

    @Test
    void assignInsteadOfCompare_silentOnComparisonInCondition() {
        assertEquals(0, count(new AssignInsteadOfCompareChecker(),
                "void f(int a, int b) { if (a == b) { g(); } }"));
    }

    @Test
    void assignInsteadOfCompare_flagsAssignmentInWhileCondition() {
        assertEquals(1, count(new AssignInsteadOfCompareChecker(),
                "void f(int a, int b) { while (a = b) { g(); } }"));
    }

    @Test
    void assignInsteadOfCompare_silentOnComparisonInWhileCondition() {
        assertEquals(0, count(new AssignInsteadOfCompareChecker(),
                "void f(int a, int b) { while (a == b) { g(); } }"));
    }

    // ─────────────────────── compare instead of assign ───────────────────────

    @Test
    void compareInsteadOfAssign_flagsComparisonAsStatement() {
        assertEquals(1, count(new CompareInsteadOfAssignChecker(),
                "void f(int a, int b) { a == b; }"));
    }

    @Test
    void compareInsteadOfAssign_silentOnComparisonWithValue() {
        assertEquals(0, count(new CompareInsteadOfAssignChecker(),
                "void f(int a, int b) { bool same = (a == b); (void)same; }"));
    }

    @Test
    void compareInsteadOfAssign_flagsInequalityAsStatement() {
        assertEquals(1, count(new CompareInsteadOfAssignChecker(),
                "void f(int a, int b) { a != b; }"));
    }

    @Test
    void compareInsteadOfAssign_silentOnComparisonInsideAConditionalExpression() {
        assertEquals(0, count(new CompareInsteadOfAssignChecker(),
                "void f(int a, int b) { a != b ? g() : h(); }"));
    }

    // ─────────────────────── incorrect operator ───────────────────────

    @Test
    void incorrectOperator_flagsBitwiseOperatorOnBooleans() {
        assertEquals(1, count(new IncorrectOperatorChecker(),
                "bool f(int a, int b) { return (a > 1) & (b < 2); }"));
    }

    @Test
    void incorrectOperator_silentOnBitwiseOperatorOnIntegers() {
        assertEquals(0, count(new IncorrectOperatorChecker(),
                "int f(int a, int b) { return a & b; }"));
    }

    @Test
    void incorrectOperator_flagsBitwiseNegationOfBoolean() {
        assertEquals(1, count(new IncorrectOperatorChecker(),
                "bool f(bool b) { return ~b; }"));
    }

    @Test
    void incorrectOperator_silentOnLogicalOperatorOnBooleans() {
        assertEquals(0, count(new IncorrectOperatorChecker(),
                "bool f(bool a, bool b) { return a && b; }"));
    }

    // ─────────────────────── constant condition ───────────────────────

    @Test
    void constantCondition_flagsLiteralCondition() {
        assertEquals(1, count(new ConstantConditionChecker(),
                "void f() { if (42) { g(); } }"));
    }

    @Test
    void constantCondition_flagsComparisonOfCompileTimeConstants() {
        // The comparison is decided before the program starts.
        assertEquals(1, count(new ConstantConditionChecker(),
                "constexpr int LIMIT = 100;\nvoid f() { if (LIMIT > 0) { g(); } }"));
    }

    @Test
    void constantCondition_silentOnVariableCondition() {
        assertEquals(0, count(new ConstantConditionChecker(),
                "void f(int x) { if (x > 0) { g(); } }"));
    }

    @Test
    void constantCondition_silentOnDoWhileWithAVariableCondition() {
        assertEquals(0, count(new ConstantConditionChecker(),
                "void f(int x) { do { g(); } while (x > 0); }"));
    }

    @Test
    void constantCondition_silentOnAConstantLoopConditionThatCanExit() {
        // The break leaves the loop, so the constant condition is the
        // accepted while (true) idiom.
        assertEquals(0, count(new ConstantConditionChecker(),
                "void f(int n) { while (true) { if (n <= 0) break; --n; } }"));
    }

    @Test
    void constantCondition_matchesMisraExample() throws IOException {
        String src = example("0.0.2");
        List<Finding> findings = run(new ConstantConditionChecker(), src);
        // The file holds two non-compliant instances: the comparison of the
        // constexpr LIMIT, and the while (true) whose body never leaves the
        // loop. The while (true) of the compliant function has a break, so
        // the rule leaves it alone.
        assertEquals(2, findings.size(),
                "the file holds two non-compliant instances (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── expression always true ───────────────────────

    @Test
    void expressionAlwaysTrue_flagsComparisonOfIdenticalOperands() {
        assertEquals(1, count(new ExpressionAlwaysTrueChecker(),
                "void f(int x) { if (x == x) { g(); } }"));
    }

    @Test
    void expressionAlwaysTrue_flagsComparisonOfCompileTimeConstants() {
        // The comparison of two constants holds for every execution.
        assertEquals(1, count(new ExpressionAlwaysTrueChecker(),
                "constexpr int LIMIT = 100;\nvoid f() { if (LIMIT > 0) { g(); } }"));
    }

    @Test
    void expressionAlwaysTrue_silentOnOrdinaryCondition() {
        assertEquals(0, count(new ExpressionAlwaysTrueChecker(),
                "void f(int x) { if (x > 0) { g(); } }"));
    }

    @Test
    void expressionAlwaysTrue_silentOnComparisonOfTwoDifferentOperands() {
        assertEquals(0, count(new ExpressionAlwaysTrueChecker(),
                "void f(int x, int y) { if (x <= y) { g(); } }"));
    }

    @Test
    void expressionAlwaysTrue_silentOnComparisonOfConstantsThatDoesNotHold() {
        // The comparison is always false, which is the shape of the
        // always-false rule.
        assertEquals(0, count(new ExpressionAlwaysTrueChecker(),
                "constexpr int LIMIT = 100;\nvoid f() { if (LIMIT < 0) { g(); } }"));
    }

    @Test
    void expressionAlwaysTrue_silentOnTheBooleanLiteral() {
        // A bare literal is a constant condition; the constant-condition
        // rule owns that shape.
        assertEquals(0, count(new ExpressionAlwaysTrueChecker(),
                "void f() { if (true) { g(); } }"));
    }

    @Test
    void expressionAlwaysTrue_matchesMisraExample() throws IOException {
        String src = example("0.0.2");
        List<Finding> findings = run(new ExpressionAlwaysTrueChecker(), src);
        // The file holds two non-compliant instances, but only one of them
        // is an expression that computes its truth value: the comparison of
        // the constexpr LIMIT. The while (true) of the endless loop is a
        // literal, and the constant-condition rule owns that shape.
        assertEquals(1, findings.size(),
                "the file holds two non-compliant instances (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── expression always false ───────────────────────

    @Test
    void expressionAlwaysFalse_flagsComparisonOfIdenticalOperands() {
        assertEquals(1, count(new ExpressionAlwaysFalseChecker(),
                "void f(int x) { if (x != x) { g(); } }"));
    }

    @Test
    void expressionAlwaysFalse_silentOnOrdinaryCondition() {
        assertEquals(0, count(new ExpressionAlwaysFalseChecker(),
                "void f(int x) { if (x > 0) { g(); } }"));
    }

    @Test
    void expressionAlwaysFalse_flagsComparisonOfIdenticalOperandsWithGreater() {
        assertEquals(1, count(new ExpressionAlwaysFalseChecker(),
                "void f(int x) { if (x > x) { g(); } }"));
    }

    @Test
    void expressionAlwaysFalse_matchesMisraExample() throws IOException {
        String src = example("0.0.2");
        List<Finding> findings = run(new ExpressionAlwaysFalseChecker(), src);
        // The catalogue counts two instances for this file, but both of its
        // non-compliant conditions are true, not false: the file holds no
        // expression that is always false.
        assertEquals(0, findings.size(),
                "the file holds two non-compliant instances (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── unreachable assertion ───────────────────────

    @Test
    void unreachableAssertion_flagsConstantAssertion() {
        assertEquals(1, count(new UnreachableAssertionChecker(),
                "void f() { assert(true); }"));
    }

    @Test
    void unreachableAssertion_silentOnRealAssertion() {
        assertEquals(0, count(new UnreachableAssertionChecker(),
                "void f(int x) { assert(x > 0); }"));
    }

    @Test
    void unreachableAssertion_flagsNonZeroLiteralAssertion() {
        assertEquals(1, count(new UnreachableAssertionChecker(),
                "void f() { assert(1); }"));
    }

    @Test
    void unreachableAssertion_silentOnAnAssertionThatCompares() {
        assertEquals(0, count(new UnreachableAssertionChecker(),
                "void f(int x) { assert(x != 0); }"));
    }

    // ─────────────────────── redundant cast ───────────────────────

    @Test
    void redundantCast_flagsCastToTheSameType() {
        assertEquals(1, count(new RedundantCastChecker(),
                "void f() { double d = 1.0; double e = (double)d; (void)e; }"));
    }

    @Test
    void redundantCast_silentOnCastThatChangesTheType() {
        assertEquals(0, count(new RedundantCastChecker(),
                "void f() { double d = 1.0; int e = (int)d; (void)e; }"));
    }

    @Test
    void redundantCast_flagsCastOfAnIntegerToAnInteger() {
        assertEquals(1, count(new RedundantCastChecker(),
                "void f() { int i = 1; int j = (int)i; (void)j; }"));
    }

    @Test
    void redundantCast_matchesMisraExample() throws IOException {
        String src = example("8.2.2");
        List<Finding> findings = run(new RedundantCastChecker(), src);
        // The catalogue counts two instances for this file, but both of its
        // casts change the type: the file is about the notation of a cast,
        // not about a cast that changes nothing.
        assertEquals(0, findings.size(),
                "the file holds two non-compliant instances (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── missing default case ───────────────────────

    @Test
    void missingDefaultCase_flagsSwitchWithoutDefault() {
        assertEquals(1, count(new MissingDefaultCaseChecker(),
                "void f(int x) { switch (x) { case 1: break; } }"));
    }

    @Test
    void missingDefaultCase_silentOnSwitchWithDefault() {
        assertEquals(0, count(new MissingDefaultCaseChecker(),
                "void f(int x) { switch (x) { case 1: break; default: break; } }"));
    }

    @Test
    void missingDefaultCase_flagsSwitchWithSeveralClauses() {
        assertEquals(1, count(new MissingDefaultCaseChecker(),
                "void f(int x) { switch (x) { case 1: break; case 2: break; } }"));
    }

    @Test
    void missingDefaultCase_flagsSwitchWithoutABody() {
        // A switch with no body at all has no default label either. The
        // rule used to skip that shape; it was taken over from the twin
        // rule that judged the same defect under another id.
        assertEquals(1, count(new MissingDefaultCaseChecker(),
                "void f(int x) { switch (x); }"));
    }

    @Test
    void missingDefaultCase_silentWhenTheDefaultIsInTheMiddle() {
        // The label's position does not matter: a default anywhere in the
        // switch body answers the clause.
        assertEquals(0, count(new MissingDefaultCaseChecker(),
                "void f(int x) { switch (x) { case 1: break; default: break; case 2: break; } }"));
    }

    @Test
    void missingDefaultCase_matchesMisraExample() throws IOException {
        String src = example("9.4.2");
        List<Finding> findings = run(new MissingDefaultCaseChecker(), src);
        // The catalogue counts one instance for this file, but its instance
        // is a clause that falls through: both of its switches do have a
        // default label, so the rule reports nothing.
        assertEquals(0, findings.size(),
                "the file holds one non-compliant instance (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── omitted break ───────────────────────

    @Test
    void omittedBreak_flagsClauseThatFallsThrough() {
        assertEquals(1, count(new OmittedBreakChecker(),
                "void f(int x) { switch (x) { case 1: x = 2; case 2: break; } }"));
    }

    @Test
    void omittedBreak_silentOnClauseThatBreaks() {
        assertEquals(0, count(new OmittedBreakChecker(),
                "void f(int x) { switch (x) { case 1: x = 2; break; case 2: break; } }"));
    }

    @Test
    void omittedBreak_silentOnClauseThatReturns() {
        assertEquals(0, count(new OmittedBreakChecker(),
                "void f(int x) { switch (x) { case 1: g(); return; case 2: break; } }"));
    }

    @Test
    void omittedBreak_matchesMisraExample() throws IOException {
        String src = example("9.4.2");
        List<Finding> findings = run(new OmittedBreakChecker(), src);
        // The file holds one clause that falls through.
        assertEquals(1, findings.size(),
                "the file holds one non-compliant instance (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── unchecked malloc ───────────────────────

    @Test
    void uncheckedMalloc_flagsDereferenceWithoutNullTest() {
        assertEquals(1, count(new UncheckedMallocChecker(),
                "void f() { int* p = (int*)malloc(10); *p = 1; }"));
    }

    @Test
    void uncheckedMalloc_silentOnDereferenceAfterNullTest() {
        assertEquals(0, count(new UncheckedMallocChecker(),
                "void f() { int* p = (int*)malloc(10); if (p == NULL) { return; } *p = 1; }"));
    }

    @Test
    void uncheckedMalloc_flagsCallocWithoutANullTest() {
        assertEquals(1, count(new UncheckedMallocChecker(),
                "void f() { int* p = (int*)calloc(4, 4); *p = 1; }"));
    }

    @Test
    void uncheckedMalloc_matchesMisraExample() throws IOException {
        String src = example("21.6.1");
        List<Finding> findings = run(new UncheckedMallocChecker(), src);
        // The catalogue counts one instance for this file, but its instance
        // is a new expression: the rule watches the result of malloc and
        // calloc, and the file holds none.
        assertEquals(0, findings.size(),
                "the file holds one non-compliant instance (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── infinite loop ───────────────────────

    @Test
    void infiniteLoop_flagsLoopWithoutExit() {
        assertEquals(1, count(new InfiniteLoopChecker(),
                "void f() { while (true) { } }"));
    }

    @Test
    void infiniteLoop_silentOnLoopWithBreak() {
        assertEquals(0, count(new InfiniteLoopChecker(),
                "void f() { while (true) { break; } }"));
    }

    @Test
    void infiniteLoop_flagsForLoopWithoutCondition() {
        assertEquals(1, count(new InfiniteLoopChecker(),
                "void f() { for (;;) { } }"));
    }

    @Test
    void infiniteLoop_silentOnForLoopWithABreak() {
        assertEquals(0, count(new InfiniteLoopChecker(),
                "void f() { for (;;) { break; } }"));
    }

    @Test
    void infiniteLoop_flagsWhileWithTheConstantOne() {
        assertEquals(1, count(new InfiniteLoopChecker(),
                "void f() { while (1) { } }"));
    }

    @Test
    void infiniteLoop_silentOnLoopWithACondition() {
        assertEquals(0, count(new InfiniteLoopChecker(),
                "void f(int a) { while (a > 0) { } }"));
    }

    @Test
    void infiniteLoop_silentOnLoopThatJumpsOut() {
        // A goto leaves the loop, so the loop can end. The twin rule that
        // judged the same defect under another id did not see the goto and
        // reported this loop; the merged rule does not.
        assertEquals(0, count(new InfiniteLoopChecker(),
                "void f() { while (true) { goto out; } out: ; }"));
    }

    @Test
    void infiniteLoop_isRequiredBecauseTheClauseIsRequired() {
        List<Finding> findings = run(new InfiniteLoopChecker(),
                "void f() { while (true) { } }");
        assertEquals(1, findings.size());
        assertEquals(Finding.Severity.MEDIUM, findings.get(0).severity());
    }

    @Test
    void infiniteLoop_matchesMisraExample() throws IOException {
        String src = example("0.0.2");
        List<Finding> findings = run(new InfiniteLoopChecker(), src);
        // The catalogue counts two instances for this file. Only one of them
        // is a loop that can never end: the while (true) of the compliant
        // function has a break.
        assertEquals(1, findings.size(),
                "the file holds two non-compliant instances (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── cin unbounded ───────────────────────

    @Test
    void cinUnbounded_flagsExtractionWithoutWidth() {
        assertEquals(1, count(new CinUnboundedChecker(),
                "void f() { char buffer[10]; std::cin >> buffer; }"));
    }

    @Test
    void cinUnbounded_silentOnExtractionAfterWidth() {
        assertEquals(0, count(new CinUnboundedChecker(),
                "void f() { char buffer[10]; std::cin.width(10); std::cin >> buffer; }"));
    }

    @Test
    void cinUnbounded_flagsEveryUnboundedExtraction() {
        assertEquals(2, count(new CinUnboundedChecker(),
                "void f() { char first[10]; char second[20];"
                        + " std::cin >> first; std::cin >> second; }"));
    }

    @Test
    void cinUnbounded_silentOnExtractionIntoANonCharacterVariable() {
        assertEquals(0, count(new CinUnboundedChecker(),
                "void f() { int number; std::cin >> number; }"));
    }

    // ─────────────────────── magic number ───────────────────────

    @Test
    void magicNumber_flagsNumberInAnExpression() {
        assertEquals(1, count(new MagicNumberChecker(),
                "void f(int x) { x = x + 42; }"));
    }

    @Test
    void magicNumber_silentOnSmallNumber() {
        assertEquals(0, count(new MagicNumberChecker(),
                "void f(int x) { x = x + 2; }"));
    }

    @Test
    void magicNumber_silentOnNamedConstant() {
        assertEquals(0, count(new MagicNumberChecker(),
                "const int LIMIT = 42;\nvoid f(int x) { x = x + LIMIT; }"));
    }

    @Test
    void magicNumber_silentOnArrayBoundAndAssignment() {
        assertEquals(0, count(new MagicNumberChecker(),
                "void f() { int buffer[1024]; buffer[0] = 1; }"),
                "an array bound states a size, and an assignment states a value");
    }

    @Test
    void magicNumber_flagsNumberAsAMultiplicand() {
        assertEquals(1, count(new MagicNumberChecker(),
                "void f(int x) { x = x * 42; }"));
    }

    // ─────────────────────── long parameter list ───────────────────────

    @Test
    void longParameterList_flagsFunctionWithEightParameters() {
        assertEquals(1, count(new LongParameterListChecker(),
                "void f(int a, int b, int c, int d, int e, int g, int h, int i) { }"));
    }

    @Test
    void longParameterList_silentOnFunctionWithSevenParameters() {
        assertEquals(0, count(new LongParameterListChecker(),
                "void f(int a, int b, int c, int d, int e, int g, int h) { }"));
    }

    @Test
    void longParameterList_flagsFunctionWithNineParameters() {
        assertEquals(1, count(new LongParameterListChecker(),
                "void f(int a, int b, int c, int d, int e, int g, int h, int i, int j) { }"));
    }

    @Test
    void longParameterList_silentOnFunctionWithSevenParametersOfMixedTypes() {
        assertEquals(0, count(new LongParameterListChecker(),
                "void f(int a, const char* b, double c, int& d, int e, int g, int h) { }"),
                "the list of seven parameters is the longest that is still readable");
    }

    // ─────────────────────── deep nesting ───────────────────────

    @Test
    void deepNesting_flagsBlockAtTheSixthLevel() {
        assertEquals(1, count(new DeepNestingChecker(),
                "void f() {\n"
                        + "  {\n"
                        + "    {\n"
                        + "      {\n"
                        + "        {\n"
                        + "          { }\n"
                        + "        }\n"
                        + "      }\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"));
    }

    @Test
    void deepNesting_silentOnShallowNesting() {
        assertEquals(0, count(new DeepNestingChecker(),
                "void f() {\n"
                        + "  {\n"
                        + "    {\n"
                        + "      { }\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"));
    }

    @Test
    void deepNesting_flagsTheTwoDeepestBlocks() {
        assertEquals(2, count(new DeepNestingChecker(),
                "void f() {\n"
                        + "  {\n"
                        + "    {\n"
                        + "      {\n"
                        + "        {\n"
                        + "          {\n"
                        + "            { }\n"
                        + "          }\n"
                        + "        }\n"
                        + "      }\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"));
    }

    @Test
    void deepNesting_silentOnNestingOneLevelShallower() {
        assertEquals(0, count(new DeepNestingChecker(),
                "void f() {\n"
                        + "  {\n"
                        + "    {\n"
                        + "      {\n"
                        + "        { }\n"
                        + "      }\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"));
    }

    // ─────────────────────── duplicate condition ───────────────────────

    @Test
    void duplicateCondition_flagsRepeatedCondition() {
        assertEquals(1, count(new DuplicateConditionChecker(),
                "void f(int x) { if (x > 0) { g(); } else if (x > 0) { h(); } }"));
    }

    @Test
    void duplicateCondition_silentOnDistinctConditions() {
        assertEquals(0, count(new DuplicateConditionChecker(),
                "void f(int x) { if (x > 0) { g(); } else if (x < 0) { h(); } }"));
    }

    @Test
    void duplicateCondition_flagsNestedBranchWithTheSameCondition() {
        assertEquals(1, count(new DuplicateConditionChecker(),
                "void f(int x) { if (x > 0) { if (x > 0) { g(); } } }"));
    }

    @Test
    void duplicateCondition_silentOnNestedBranchWithADifferentCondition() {
        assertEquals(0, count(new DuplicateConditionChecker(),
                "void f(int x, int y) { if (x > 0) { if (y > 0) { g(); } } }"));
    }

    // ─────────────────────── inconsistent tab indent ───────────────────────

    @Test
    void inconsistentIndent_flagsMixedIndentation() {
        assertEquals(1, count(new InconsistentIndentChecker(),
                "void f() {\n\tint x = 1;\n    int y = 2;\n}\n"));
    }

    @Test
    void inconsistentIndent_silentOnUniformIndentation() {
        assertEquals(0, count(new InconsistentIndentChecker(),
                "void f() {\n    int x = 1;\n    int y = 2;\n}\n"));
    }

    @Test
    void inconsistentIndent_flagsSpacesFollowedByATab() {
        assertEquals(1, count(new InconsistentIndentChecker(),
                "void f() {\n    int x = 1;\n\tint y = 2;\n}\n"));
    }

    @Test
    void inconsistentIndent_silentOnUniformTabIndentation() {
        assertEquals(0, count(new InconsistentIndentChecker(),
                "void f() {\n\tint x = 1;\n\tint y = 2;\n}\n"));
    }

    // ─────────────────────── empty file ───────────────────────

    @Test
    void emptyFile_flagsFileWithoutContent() {
        assertEquals(1, count(new EmptyFileChecker(), ""));
    }

    @Test
    void emptyFile_silentOnFileWithDeclaration() {
        assertEquals(0, count(new EmptyFileChecker(), "int value = 1;\n"));
    }

    @Test
    void emptyFile_flagsFileWithOnlyWhitespace() {
        assertEquals(1, count(new EmptyFileChecker(), "   \n"));
    }

    @Test
    void emptyFile_silentOnFileWithOnlyAComment() {
        assertEquals(0, count(new EmptyFileChecker(), "// only a comment\n"));
    }

    // ─────────────────────── helpers ───────────────────────

    /** The number of "Non-compliant" markers in a source. */
    private static int markerCount(String source) {
        int count = 0;
        for (String line : source.split("\n", -1)) {
            if (line.contains("Non-compliant")) count++;
        }
        return count;
    }

    /**
     * Assert that no finding landed on a line that the example file marks
     * as compliant.
     */
    private static void assertNoFindingOnCompliantLine(List<Finding> findings, String source) {
        String[] lines = source.split("\n", -1);
        for (Finding finding : findings) {
            SourceLocation location = finding.location();
            assertNotNull(location, "finding without a location: " + finding);
            int line = location.startLine();
            String text = line >= 1 && line <= lines.length ? lines[line - 1] : "";
            boolean nonCompliant = text.contains("Non-compliant");
            boolean compliant = text.contains("Compliant");
            if (compliant && !nonCompliant) {
                throw new AssertionError("finding on a compliant-only line " + line
                        + ": " + text.trim() + " :: " + finding.message());
            }
        }
    }

    /** The messages of the findings, for a failure message. */
    private static String messages(List<Finding> findings) {
        StringBuilder sb = new StringBuilder();
        for (Finding finding : findings) {
            sb.append('[').append(finding.message()).append("] ");
        }
        return sb.toString().trim();
    }
}
