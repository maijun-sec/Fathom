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
import static io.github.maijunsec.fathom.style.RuleTestSupport.parseC;
import static io.github.maijunsec.fathom.style.RuleTestSupport.run;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.ast.AstParser;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Tests for the function rules.
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * the expected number of findings - and a negative test - a snippet that
 * looks similar but must produce none.</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked
 * against that file as well. The example file marks the non-compliant
 * instances with a "Non-compliant" comment and the compliant ones with a
 * "Compliant" comment; no finding may land on a line that is marked
 * compliant only.</p>
 *
 * <p>Four of the counts differ from the number of non-compliant instances
 * of the example file, because the file exercises a construct that the rule
 * does not detect. Each of those tests says why.</p>
 */
class FunctionRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── recursion ───────────────────────

    @Test
    void noRecursion_flagsSelfCall() {
        String src = """
                int fact(int n) {
                    if (n <= 1) { return 1; }
                    return n * fact(n - 1);
                }
                """;
        assertEquals(1, count(new NoRecursionChecker(), src));
    }

    @Test
    void noRecursion_flagsMutualCall() {
        String src = """
                int ping(int);
                int pong(int x) { return ping(x); }
                int ping(int x) { return pong(x); }
                """;
        assertEquals(1, count(new NoRecursionChecker(), src));
    }

    @Test
    void noRecursion_silentOnPlainCall() {
        String src = """
                int twice(int n) { return n * 2; }
                """;
        assertEquals(0, count(new NoRecursionChecker(), src));
    }

    @Test
    void noRecursion_silentOnACallThatIsNoCycle() {
        String src = """
                int a(int n) { return n; }
                int b(int n) { return a(n); }
                """;
        assertEquals(0, count(new NoRecursionChecker(), src));
    }

    @Test
    void noRecursion_matchesMisraExample() throws IOException {
        String src = example("8.2.10");
        List<Finding> findings = run(new NoRecursionChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds one direct and one mutual recursion ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── shadowing ───────────────────────

    @Test
    void parameterShadowing_flagsLocalThatHidesAParameter() {
        String src = """
                void f(int value) {
                    int value = 1;
                    (void)value;
                }
                """;
        assertEquals(1, count(new ParameterShadowingChecker(), src));
    }

    @Test
    void parameterShadowing_silentOnDistinctName() {
        String src = """
                void f(int value) {
                    int other = value;
                    (void)other;
                }
                """;
        assertEquals(0, count(new ParameterShadowingChecker(), src));
    }

    @Test
    void parameterShadowing_silentOnALocalThatHidesASiblingScope() {
        String src = """
                void f() {
                    { int value = 1; (void)value; }
                    { int value = 2; (void)value; }
                }
                """;
        assertEquals(0, count(new ParameterShadowingChecker(), src));
    }

    @Test
    void parameterShadowing_matchesMisraExample() throws IOException {
        String src = example("6.4.1");
        List<Finding> findings = run(new ParameterShadowingChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one declaration that hides an outer scope name ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── references to temporaries ───────────────────────

    @Test
    void nonConstRefToTemporary_flagsTemporaryPassedToNonConstReference() {
        String src = """
                struct S { int v; };
                void takes(S& s);
                void f() { takes(S()); }
                """;
        assertEquals(1, count(new NonConstRefToTemporaryChecker(), src));
    }

    @Test
    void nonConstRefToTemporary_silentOnLvalueArgument() {
        String src = """
                struct S { int v; };
                void takes(S& s);
                void f(S s) { takes(s); }
                """;
        assertEquals(0, count(new NonConstRefToTemporaryChecker(), src));
    }

    @Test
    void nonConstRefToTemporary_silentOnConstReferenceParameter() {
        String src = """
                struct S { int v; };
                void takes(const S& s);
                void f() { takes(S()); }
                """;
        assertEquals(0, count(new NonConstRefToTemporaryChecker(), src));
    }

    @Test
    void nonConstRefToTemporary_flagsReferenceInitialisedWithATemporary() {
        String src = """
                void f() { int& r = 42; (void)r; }
                """;
        assertEquals(1, count(new NonConstRefToTemporaryChecker(), src));
    }

    @Test
    void nonConstRefToTemporary_silentOnReferenceInitialisedWithALocal() {
        String src = """
                void f() { int local = 1; int& r = local; (void)r; }
                """;
        assertEquals(0, count(new NonConstRefToTemporaryChecker(), src));
    }

    // ─────────────────────── array parameters ───────────────────────

    @Test
    void arrayParameterStatic_flagsStaticInsideTheBrackets() {
        String src = "void f(int a[static 10]);";
        assertEquals(1, count(new ArrayParameterStaticChecker(), parseC(src)));
    }

    @Test
    void arrayParameterStatic_silentOnPlainArrayParameter() {
        String src = "void f(int a[10]);";
        assertEquals(0, count(new ArrayParameterStaticChecker(), parseC(src)));
    }

    @Test
    void arrayParameterStatic_flagsStaticInTwoParameters() {
        String src = "void f(int a[static 4], int b[static 8]);";
        assertEquals(2, count(new ArrayParameterStaticChecker(), parseC(src)));
    }

    @Test
    void arrayParameterStatic_silentOnAMultiDimensionalArrayWithoutStatic() {
        String src = "void f(int a[10][20]);";
        assertEquals(0, count(new ArrayParameterStaticChecker(), parseC(src)));
    }

    @Test
    void arrayParameterSize_flagsLocalVariableOfArrayType() {
        String src = """
                void f() {
                    int buf[10];
                    (void)buf[0];
                }
                """;
        assertEquals(1, count(new ArrayParameterSizeChecker(), src));
    }

    @Test
    void arrayParameterSize_flagsDataMemberOfArrayType() {
        String src = """
                struct S {
                    int member[10];
                };
                """;
        assertEquals(1, count(new ArrayParameterSizeChecker(), src));
    }

    @Test
    void arrayParameterSize_silentOnPointerToAnArray() {
        String src = "int (*pointer)[10];";
        assertEquals(0, count(new ArrayParameterSizeChecker(), src));
    }

    @Test
    void arrayParameterSize_silentOnArrayParameter() {
        String src = "void f(int a[10]);";
        assertEquals(0, count(new ArrayParameterSizeChecker(), src));
    }

    @Test
    void arrayParameterSize_silentOnATypedefOfAnArray() {
        String src = "typedef int arr[10];";
        assertEquals(0, count(new ArrayParameterSizeChecker(), src));
    }

    @Test
    void arrayParameterSize_matchesMisraExample() throws IOException {
        String src = example("11.3.1");
        List<Finding> findings = run(new ArrayParameterSizeChecker(), src);
        assertEquals(1, findings.size(),
                "the file declares one variable of array type (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the section "
                        + "header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── discarded return value ───────────────────────

    @Test
    void returnValueUnused_flagsDiscardedResult() {
        String src = """
                int compute();
                void f() { compute(); }
                """;
        assertEquals(1, count(new ReturnValueUnusedChecker(), src));
    }

    @Test
    void returnValueUnused_silentOnCapturedResult() {
        String src = """
                int compute();
                void f() { int v = compute(); (void)v; }
                """;
        assertEquals(0, count(new ReturnValueUnusedChecker(), src));
    }

    @Test
    void returnValueUnused_silentOnCastToVoid() {
        String src = """
                int compute();
                void f() { (void)compute(); }
                """;
        assertEquals(0, count(new ReturnValueUnusedChecker(), src));
    }

    @Test
    void returnValueUnused_silentOnVoidCall() {
        String src = """
                void nothing();
                void f() { nothing(); }
                """;
        assertEquals(0, count(new ReturnValueUnusedChecker(), src));
    }

    @Test
    void returnValueUnused_matchesMisraExample() throws IOException {
        String src = example("0.1.2");
        List<Finding> findings = run(new ReturnValueUnusedChecker(), src);
        assertEquals(2, findings.size(),
                "the file discards two results ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── modified parameter ───────────────────────

    @Test
    void parameterModified_flagsAssignmentToAParameter() {
        String src = """
                void f(int x) { x = 1; }
                """;
        assertEquals(1, count(new ParameterModifiedChecker(), src));
    }

    @Test
    void parameterModified_flagsIncrementOfAParameter() {
        String src = """
                void f(int x) { x++; }
                """;
        assertEquals(1, count(new ParameterModifiedChecker(), src));
    }

    @Test
    void parameterModified_silentOnReadOfAParameter() {
        String src = """
                void f(int x) { int y = x; (void)y; }
                """;
        assertEquals(0, count(new ParameterModifiedChecker(), src));
    }

    @Test
    void parameterModified_silentOnAnAssignmentToALocal() {
        String src = """
                void f(int x) { int y = 0; y += 1; (void)y; }
                """;
        assertEquals(0, count(new ParameterModifiedChecker(), src));
    }

    // ─────────────────────── variadic arguments ───────────────────────

    @Test
    void variadicArgsUsed_flagsTheFeaturesOfTheHeader() {
        String src = """
                extern void vaf(int n, ...);
                void f() {
                    va_list ap;
                    va_start(ap, n);
                    (void)va_arg(ap, int);
                    va_end(ap);
                }
                """;
        assertEquals(4, count(new VariadicArgsUsedChecker(), src));
    }

    @Test
    void variadicArgsUsed_silentOnCallToAFixedFunction() {
        String src = """
                extern void plain(int n);
                void f() { plain(1); }
                """;
        assertEquals(0, count(new VariadicArgsUsedChecker(), src));
    }

    @Test
    void variadicArgsUsed_silentOnACallToAVariadicFunction() {
        String src = """
                extern void vaf(int n, ...);
                void f() { vaf(1, 2); }
                """;
        assertEquals(0, count(new VariadicArgsUsedChecker(), src),
                "the clause forbids the features of the header, and a call to a "
                        + "variadic function uses none of them");
    }

    @Test
    void variadicArgsUsed_silentOnTheAddressOfAVariadicFunction() {
        String src = """
                extern void vaf(int n, ...);
                void f() { void (*p)(int, ...) = &vaf; (void)p; }
                """;
        assertEquals(0, count(new VariadicArgsUsedChecker(), src),
                "the address of a variadic function uses none of the features "
                        + "of the header");
    }

    @Test
    void variadicArgsUsed_matchesMisraExample() throws IOException {
        String src = example("21.10.1");
        List<Finding> findings = run(new VariadicArgsUsedChecker(), src);
        assertEquals(4, findings.size(),
                "the file uses the type va_list and the three macros "
                        + "va_start, va_arg and va_end (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the "
                        + "section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── use before declaration ───────────────────────

    @Test
    void functionDeclaredAfterUse_flagsCallBeforeTheDeclaration() {
        String src = """
                void f() { g(); }
                void g();
                """;
        assertEquals(1, count(new FunctionDeclaredAfterUseChecker(), src));
    }

    @Test
    void functionDeclaredAfterUse_silentOnCallAfterTheDeclaration() {
        String src = """
                void g();
                void f() { g(); }
                """;
        assertEquals(0, count(new FunctionDeclaredAfterUseChecker(), src));
    }

    @Test
    void functionDeclaredAfterUse_flagsCallBeforeTheDefinition() {
        String src = """
                void f() { g(); }
                void g() { }
                """;
        assertEquals(1, count(new FunctionDeclaredAfterUseChecker(), src));
    }

    @Test
    void functionDeclaredAfterUse_silentOnACallToAnUndeclaredFunction() {
        String src = """
                void f() { g(); }
                """;
        assertEquals(0, count(new FunctionDeclaredAfterUseChecker(), src));
    }

    // ─────────────────────── missing return ───────────────────────

    @Test
    void exitPathNoReturn_flagsPathThatFallsOffTheEnd() {
        String src = """
                int f(int x) {
                    if (x < 0) { return -x; }
                }
                """;
        assertEquals(1, count(new ExitPathNoReturnChecker(), src));
    }

    @Test
    void exitPathNoReturn_silentOnBothBranchesReturning() {
        String src = """
                int f(int x) {
                    if (x < 0) { return -x; } else { return x; }
                }
                """;
        assertEquals(0, count(new ExitPathNoReturnChecker(), src));
    }

    @Test
    void exitPathNoReturn_silentOnVoidFunction() {
        String src = """
                void f(int x) {
                    if (x < 0) { return; }
                }
                """;
        assertEquals(0, count(new ExitPathNoReturnChecker(), src));
    }

    @Test
    void exitPathNoReturn_silentOnConstructor() {
        String src = """
                struct S {
                    S(int x) { (void)x; }
                };
                """;
        assertEquals(0, count(new ExitPathNoReturnChecker(), src));
    }

    @Test
    void exitPathNoReturn_matchesMisraExample() throws IOException {
        String src = example("9.6.5");
        List<Finding> findings = run(new ExitPathNoReturnChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one function that misses a return ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── empty body ───────────────────────

    @Test
    void emptyFunctionBody_flagsEmptyBody() {
        String src = """
                void f() { }
                """;
        assertEquals(1, count(new EmptyFunctionBodyChecker(), src));
    }

    @Test
    void emptyFunctionBody_silentOnBodyWithAStatement() {
        String src = """
                void f() { int x = 1; (void)x; }
                """;
        assertEquals(0, count(new EmptyFunctionBodyChecker(), src));
    }

    @Test
    void emptyFunctionBody_silentOnEmptyConstructor() {
        String src = """
                struct S {
                    S() { }
                    int v;
                };
                """;
        assertEquals(0, count(new EmptyFunctionBodyChecker(), src));
    }

    @Test
    void emptyFunctionBody_flagsBodyWithOnlyANullStatement() {
        String src = """
                void f() { ; }
                """;
        assertEquals(1, count(new EmptyFunctionBodyChecker(), src));
    }

    // ─────────────────────── unused function ───────────────────────

    @Test
    void unusedFunction_flagsStaticFunctionThatIsNeverCalled() {
        String src = """
                static void helper() { }
                """;
        assertEquals(1, count(new UnusedFunctionChecker(), src));
    }

    @Test
    void unusedFunction_silentOnStaticFunctionThatIsCalled() {
        String src = """
                static void helper() { }
                void caller() { helper(); }
                """;
        assertEquals(0, count(new UnusedFunctionChecker(), src));
    }

    @Test
    void unusedFunction_flagsTwoStaticFunctionsThatAreNeverCalled() {
        String src = """
                static void helper() { }
                static void other() { }
                """;
        assertEquals(2, count(new UnusedFunctionChecker(), src));
    }

    @Test
    void unusedFunction_matchesMisraExample() throws IOException {
        String src = example("0.2.4");
        List<Finding> findings = run(new UnusedFunctionChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one helper in an anonymous namespace that is "
                        + "never called, and an anonymous namespace has internal "
                        + "linkage like the static keyword (" + markerCount(src) + " "
                        + "\"Non-compliant\" markers, one of which is the section "
                        + "header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── unused parameter ───────────────────────

    @Test
    void unusedParameter_flagsParameterThatIsNeverUsed() {
        String src = """
                int f(int a, int b) { return b + 1; }
                """;
        assertEquals(1, count(new UnusedParameterChecker(), src));
    }

    @Test
    void unusedParameter_silentOnParametersThatAreUsed() {
        String src = """
                int f(int a, int b) { return a + b; }
                """;
        assertEquals(0, count(new UnusedParameterChecker(), src));
    }

    @Test
    void unusedParameter_silentOnAnUnnamedParameter() {
        String src = """
                int f(int) { return 1; }
                """;
        assertEquals(0, count(new UnusedParameterChecker(), src));
    }

    @Test
    void unusedParameter_matchesMisraExample() throws IOException {
        String src = example("0.2.2");
        List<Finding> findings = run(new UnusedParameterChecker(), src);
        assertEquals(2, findings.size(),
                "the file holds two unused parameters ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── long parameter list ───────────────────────

    @Test
    void functionTooManyParams_flagsLongParameterList() {
        String src = """
                void f(int a, int b, int c, int d, int e, int g) { }
                """;
        assertEquals(1, count(new FunctionTooManyParamsChecker(), src));
    }

    @Test
    void functionTooManyParams_silentOnShortParameterList() {
        String src = """
                void f(int a, int b, int c, int d, int e) { }
                """;
        assertEquals(0, count(new FunctionTooManyParamsChecker(), src));
    }

    @Test
    void functionTooManyParams_flagsAnEvenLongerParameterList() {
        String src = """
                void f(int a, int b, int c, int d, int e, int g, int h) { }
                """;
        assertEquals(1, count(new FunctionTooManyParamsChecker(), src));
    }

    @Test
    void functionTooManyParams_silentOnAVariadicParameterList() {
        String src = """
                void f(int a, int b, int c, int d, int e, ...) { }
                """;
        assertEquals(0, count(new FunctionTooManyParamsChecker(), src));
    }

    // ─────────────────────── definition in a header ───────────────────────

    @Test
    void functionDefinedInHeader_flagsNonInlineDefinitionInAHeader() {
        String src = """
                int f() { return 1; }
                """;
        IASTTranslationUnit tu = AstParser.parse(src, true, List.of(), "widget.h");
        assertEquals(1, count(new FunctionDefinedInHeaderChecker(), tu));
    }

    @Test
    void functionDefinedInHeader_silentOnInlineDefinitionInAHeader() {
        String src = """
                inline int f() { return 1; }
                """;
        IASTTranslationUnit tu = AstParser.parse(src, true, List.of(), "widget.h");
        assertEquals(0, count(new FunctionDefinedInHeaderChecker(), tu));
    }

    @Test
    void functionDefinedInHeader_silentOnDefinitionInASourceFile() {
        String src = """
                int f() { return 1; }
                """;
        IASTTranslationUnit tu = AstParser.parse(src, true, List.of(), "widget.cpp");
        assertEquals(0, count(new FunctionDefinedInHeaderChecker(), tu));
    }

    @Test
    void functionDefinedInHeader_flagsNonInlineDefinitionInAnotherHeader() {
        String src = """
                int f() { return 1; }
                """;
        IASTTranslationUnit tu = AstParser.parse(src, true, List.of(), "widget.hpp");
        assertEquals(1, count(new FunctionDefinedInHeaderChecker(), tu));
    }

    @Test
    void functionDefinedInHeader_matchesMisraExample() throws IOException {
        String src = example("6.2.4");
        List<Finding> findings = run(new FunctionDefinedInHeaderChecker(), src);
        assertEquals(0, findings.size(),
                "the example file stands in for a header, but it is a .cpp file, "
                        + "so this rule - which looks at the file name - has "
                        + "nothing to report (" + markerCount(src) + " "
                        + "\"Non-compliant\" markers, one of which is the section "
                        + "header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── return type mismatch ───────────────────────

    @Test
    void inconsistentReturnType_flagsValueOfTheWrongType() {
        String src = """
                struct S { int v; };
                int f() { return S(); }
                """;
        assertEquals(1, count(new InconsistentReturnTypeChecker(), src));
    }

    @Test
    void inconsistentReturnType_silentOnMatchingType() {
        String src = """
                struct S { int v; };
                S f() { return S(); }
                """;
        assertEquals(0, count(new InconsistentReturnTypeChecker(), src));
    }

    @Test
    void inconsistentReturnType_flagsAValueReturnedFromAPointerFunction() {
        String src = """
                int* f() { return 1; }
                """;
        assertEquals(1, count(new InconsistentReturnTypeChecker(), src));
    }

    @Test
    void inconsistentReturnType_matchesMisraExample() throws IOException {
        String src = example("9.6.5");
        List<Finding> findings = run(new InconsistentReturnTypeChecker(), src);
        assertEquals(0, findings.size(),
                "the non-compliant instance of the file is a missing return, "
                        + "which the exit-path rule reports, not a value of the "
                        + "wrong type (" + markerCount(src) + " \"Non-compliant\" "
                        + "markers, one of which is the section header) :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── wrong number of arguments ───────────────────────

    @Test
    void incorrectNumberOfArguments_flagsTooFewArguments() {
        String src = """
                void f(int a);
                void caller() { f(); }
                """;
        assertEquals(1, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_flagsTooManyArguments() {
        String src = """
                void f(int a);
                void caller() { f(1, 2); }
                """;
        assertEquals(1, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_silentOnMatchingArgumentCount() {
        String src = """
                void f(int a);
                void caller() { f(1); }
                """;
        assertEquals(0, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_silentOnAVariadicCallWithEnoughArguments() {
        String src = """
                extern void vaf(int n, ...);
                void caller() { vaf(1, 2, 3); }
                """;
        assertEquals(0, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_flagsClassPassedThroughTheEllipsis() {
        String src = """
                struct S { int x; };
                extern void vaf(int n, ...);
                void f(S s) { vaf(1, s); }
                """;
        assertEquals(1, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_flagsClassTemporaryPassedThroughTheEllipsis() {
        String src = """
                struct S { int x; };
                extern void vaf(int n, ...);
                void f() { vaf(1, S{}); }
                """;
        assertEquals(1, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_silentOnBuiltInPassedThroughTheEllipsis() {
        String src = """
                extern void vaf(int n, ...);
                void f(int x, double d) { vaf(2, x, d); }
                """;
        assertEquals(0, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_silentOnClassPassedToAFixedParameter() {
        String src = """
                struct S { int x; };
                void takes(S s);
                void f(S s) { takes(s); }
                """;
        assertEquals(0, count(new IncorrectNumberOfArgumentsChecker(), src));
    }

    @Test
    void incorrectNumberOfArguments_reportsTheCountAndTheEllipsisArgumentApart() {
        String src = """
                struct S { int x; };
                void takes(int a);
                extern void vaf(int n, ...);
                void f(S s) { takes(s, s); vaf(1, s); }
                """;
        List<Finding> findings = run(new IncorrectNumberOfArgumentsChecker(), src);
        assertEquals(2, findings.size(),
                "the count of the first call and the type of the argument that "
                        + "goes through the ellipsis of the second one are two "
                        + "findings of their own :: " + messages(findings));
    }

    @Test
    void incorrectNumberOfArguments_matchesMisraExample() throws IOException {
        String src = example("8.2.11");
        List<Finding> findings = run(new IncorrectNumberOfArgumentsChecker(), src);
        assertEquals(1, findings.size(),
                "the file passes a class type through an ellipsis (" + markerCount(src)
                        + " \"Non-compliant\" markers, one of which is the section "
                        + "header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── argument type mismatch ───────────────────────

    @Test
    void variableAsArgument_flagsClassPassedToAVariadicParameter() {
        String src = """
                struct S { int x; };
                extern void vaf(int n, ...);
                void f(S s) { vaf(1, s); }
                """;
        assertEquals(1, count(new VariableAsArgumentChecker(), src));
    }

    @Test
    void variableAsArgument_silentOnBuiltInPassedToAVariadicParameter() {
        String src = """
                extern void vaf(int n, ...);
                void f(int x, double d) { vaf(2, x, d); }
                """;
        assertEquals(0, count(new VariableAsArgumentChecker(), src));
    }

    @Test
    void variableAsArgument_silentOnAClassTypePassedToAMatchingParameter() {
        String src = """
                struct S { int x; };
                void takes(S s);
                void f(S s) { takes(s); }
                """;
        assertEquals(0, count(new VariableAsArgumentChecker(), src));
    }

    @Test
    void variableAsArgument_matchesMisraExample() throws IOException {
        String src = example("8.2.11");
        List<Finding> findings = run(new VariableAsArgumentChecker(), src);
        assertEquals(1, findings.size(),
                "the file passes a class type to a variadic parameter ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── local reference ───────────────────────

    @Test
    void returnLocalReference_flagsReferenceToALocal() {
        String src = """
                int& f() {
                    int x = 42;
                    return x;
                }
                """;
        assertEquals(1, count(new ReturnLocalReferenceChecker(), src));
    }

    @Test
    void returnLocalReference_silentOnReferenceToAStatic() {
        String src = """
                static int persistent = 0;
                int& f() { return persistent; }
                """;
        assertEquals(0, count(new ReturnLocalReferenceChecker(), src));
    }

    @Test
    void returnLocalReference_silentOnReferenceToAParameter() {
        String src = """
                int& f(int& in) { return in; }
                """;
        assertEquals(0, count(new ReturnLocalReferenceChecker(), src));
    }

    @Test
    void returnLocalReference_matchesMisraExample() throws IOException {
        String src = example("6.8.2");
        List<Finding> findings = run(new ReturnLocalReferenceChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant instance for this rule - the "
                        + "reference to a local - and one for the pointer rule ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── local pointer ───────────────────────

    @Test
    void returnLocalPointer_flagsPointerToALocal() {
        String src = """
                int* f() {
                    int y = 1;
                    return &y;
                }
                """;
        assertEquals(1, count(new ReturnLocalPointerChecker(), src));
    }

    @Test
    void returnLocalPointer_silentOnPointerToAStatic() {
        String src = """
                static int persistent = 0;
                int* f() { return &persistent; }
                """;
        assertEquals(0, count(new ReturnLocalPointerChecker(), src));
    }

    @Test
    void returnLocalPointer_silentOnAPointerToAMember() {
        String src = """
                struct S {
                    int v;
                    int* f() { return &v; }
                };
                """;
        assertEquals(0, count(new ReturnLocalPointerChecker(), src));
    }

    @Test
    void returnLocalPointer_matchesMisraExample() throws IOException {
        String src = example("6.8.2");
        List<Finding> findings = run(new ReturnLocalPointerChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one non-compliant instance for this rule - the "
                        + "pointer to a local - and one for the reference rule ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── address of a local stored for longer ───────────────────────

    @Test
    void initializerLocalReference_flagsAddressStoredInAFileScopeVariable() {
        String src = """
                int* g_long_lived = nullptr;
                void f() {
                    int local = 42;
                    g_long_lived = &local;
                }
                """;
        assertEquals(1, count(new InitializerLocalReferenceChecker(), src));
    }

    @Test
    void initializerLocalReference_silentOnPointerThatStaysLocal() {
        String src = """
                int* g_long_lived = nullptr;
                void f() {
                    int local = 42;
                    int* p = &local;
                    (void)p;
                }
                """;
        assertEquals(0, count(new InitializerLocalReferenceChecker(), src));
    }

    @Test
    void initializerLocalReference_silentOnValueStoredInAFileScopeVariable() {
        String src = """
                int shared = 0;
                void f() {
                    int local = 42;
                    shared = local;
                }
                """;
        assertEquals(0, count(new InitializerLocalReferenceChecker(), src));
    }

    @Test
    void initializerLocalReference_matchesMisraExample() throws IOException {
        String src = example("6.8.3");
        List<Finding> findings = run(new InitializerLocalReferenceChecker(), src);
        assertEquals(1, findings.size(),
                "the file stores the address of a local in a file scope variable ("
                        + markerCount(src) + " \"Non-compliant\" markers, one of "
                        + "which is the section header) :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── dynamic exception specification ───────────────────────

    @Test
    void dynamicExceptionSpec_flagsSwapOfAClassTypeWithoutNoexcept() {
        String src = """
                struct S { int v; };
                void swap(S& a, S& b) { }
                """;
        assertEquals(1, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_flagsMemberSwapOfAClassTypeWithoutNoexcept() {
        String src = """
                struct S {
                    int v;
                    void swap(S& other) { }
                };
                """;
        assertEquals(1, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_flagsHashOfAClassTypeWithoutNoexcept() {
        String src = """
                struct S { int v; };
                int hash(const S& s) { return s.v; }
                """;
        assertEquals(1, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_flagsNoexceptFalseOnASwapOfAClassType() {
        String src = """
                struct S { int v; };
                void swap(S& a, S& b) noexcept(false) { }
                """;
        assertEquals(1, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_silentOnASwapThatIsNoexcept() {
        String src = """
                struct S { int v; };
                void swap(S& a, S& b) noexcept { }
                """;
        assertEquals(0, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_silentOnASwapThatThrowsItself() {
        String src = """
                struct S { int v; };
                void swap(S& a, S& b) { throw 1; }
                """;
        assertEquals(0, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_silentOnASwapOfScalars() {
        String src = """
                void swap(int& a, int& b) { }
                """;
        assertEquals(0, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_silentOnAFunctionOfAnotherName() {
        String src = """
                struct S { int v; };
                void exchange(S& a, S& b) { }
                """;
        assertEquals(0, count(new DynamicExceptionSpecChecker(), src));
    }

    @Test
    void dynamicExceptionSpec_matchesMisraExample() throws IOException {
        String src = example("18.4.1");
        List<Finding> findings = run(new DynamicExceptionSpecChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one exception-unfriendly function that is not "
                        + "declared noexcept (" + markerCount(src) + " \"Non-compliant\" "
                        + "markers, one of which is the section header) :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── noexcept function that throws ───────────────────────

    @Test
    void noexceptThrow_flagsNoexceptFunctionThatThrows() {
        assertEquals(1, count(new NoexceptThrowChecker(),
                "void f() noexcept { throw 1; }"));
    }

    @Test
    void noexceptThrow_flagsNoexceptMemberFunctionThatThrows() {
        assertEquals(1, count(new NoexceptThrowChecker(),
                "struct S { void f() noexcept { throw 1; } };"));
    }

    @Test
    void noexceptThrow_flagsNoexceptFunctionThatThrowsInsideATryBlock() {
        assertEquals(1, count(new NoexceptThrowChecker(),
                "void f() noexcept { try { throw 1; } catch (...) { } }"));
    }

    @Test
    void noexceptThrow_silentOnNoexceptFunctionThatDoesNotThrow() {
        assertEquals(0, count(new NoexceptThrowChecker(),
                "void f() noexcept { g(); }"));
    }

    @Test
    void noexceptThrow_silentOnAFunctionWithoutAnExceptionSpecification() {
        assertEquals(0, count(new NoexceptThrowChecker(),
                "void f() { throw 1; }"));
    }

    @Test
    void noexceptThrow_silentOnNoexceptFalse() {
        assertEquals(0, count(new NoexceptThrowChecker(),
                "void f() noexcept(false) { throw 1; }"));
    }

    @Test
    void noexceptThrow_matchesMisraExample() throws IOException {
        String src = example("18.5.1");
        List<Finding> findings = run(new NoexceptThrowChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one noexcept function that throws :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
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
