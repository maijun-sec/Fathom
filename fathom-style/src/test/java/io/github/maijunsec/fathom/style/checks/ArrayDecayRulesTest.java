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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;
import io.github.maijunsec.fathom.style.ast.MisraBaseline;

/**
 * Tests for the rules of MISRA C++:2023 clause 7.11.2 (an array that decays
 * to a pointer), of clause 7.0.1 (a conversion from {@code bool}) and of the
 * array-to-pointer conversion outside a call argument.
 *
 * <p>Every rule gets two positive cases - two shapes the rule has to
 * report - and two negative cases - two shapes it has to leave alone. The
 * second case of each kind is a different shape of the same weakness, not the
 * first snippet with another name in it.</p>
 *
 * <p>Two rules share the array decay: {@code array-decay-in-arg} reports the
 * array that is passed as an argument, which is the case clause 7.11.2 names,
 * and {@code implicit-array-decay} reports the array that is converted to a
 * pointer anywhere else. The tests below pin that the two do not report the
 * same place.</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked against
 * that file as well: the example file marks the non-compliant instances with
 * a "Non-compliant" comment and the compliant ones with a "Compliant"
 * comment; no finding may land on a line that is marked compliant only.</p>
 */
class ArrayDecayRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── implicit-array-decay ───────────────────────

    @Test
    void implicitArrayDecay_flagsAnArrayThatInitialisesAPointer() {
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(),
                "void f() {\n"
                        + "    int a[3];\n"
                        + "    int* p = a;\n"
                        + "    (void)p;\n"
                        + "}\n"));
    }

    @Test
    void implicitArrayDecay_flagsAnArrayThatIsAssignedToAPointer() {
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(),
                "void f() {\n"
                        + "    int a[3];\n"
                        + "    int* p = nullptr;\n"
                        + "    p = a;\n"
                        + "}\n"));
    }

    @Test
    void implicitArrayDecay_flagsAnArrayThatIsReturnedFromAPointerFunction() {
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(),
                "int* g(int a[3]) {\n"
                        + "    return a;\n"
                        + "}\n"));
    }

    @Test
    void implicitArrayDecay_silentWhenTheArrayIsPassedAsAnArgument() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(),
                "void g(int*);\n"
                        + "void f() {\n"
                        + "    int a[3];\n"
                        + "    g(a);\n"
                        + "}\n"));
    }

    @Test
    void implicitArrayDecay_silentOnAStringLiteral() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(),
                "void f() {\n"
                        + "    const char* p = \"text\";\n"
                        + "    (void)p;\n"
                        + "}\n"));
    }

    @Test
    void implicitArrayDecay_silentOnTheSubscriptOfAnArray() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(),
                "void f() {\n"
                        + "    int a[3];\n"
                        + "    int v = a[0];\n"
                        + "    (void)v;\n"
                        + "}\n"));
    }

    @Test
    void implicitArrayDecay_silentOnAnExplicitCast() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(),
                "void f() {\n"
                        + "    int a[3];\n"
                        + "    int* p = (int*)a;\n"
                        + "    (void)p;\n"
                        + "}\n"));
    }

    @Test
    void implicitArrayDecay_silentWhenTheTargetIsNotAPointer() {
        assertEquals(0, count(new ImplicitArrayToPointerDecayChecker(),
                "void f() {\n"
                        + "    int a[3];\n"
                        + "    int b[3] = a;\n"
                        + "    (void)b;\n"
                        + "}\n"));
    }

    @Test
    void theTwoDecayRulesDoNotReportTheSamePlace() {
        String source = "void g(int*);\n"
                + "void f() {\n"
                + "    int a[3];\n"
                + "    int* p = a;\n"
                + "    g(a);\n"
                + "    (void)p;\n"
                + "}\n";
        assertEquals(1, count(new ImplicitArrayToPointerDecayChecker(), source));
        assertEquals(1, count(new ArrayDecayInArgChecker(), source));
    }

    // ─────────────────────── array-decay-in-arg ───────────────────────

    @Test
    void arrayDecayInArg_flagsAnArrayArgumentPassedToAPointerParameter() {
        assertEquals(1, count(new ArrayDecayInArgChecker(),
                "void g(int32_t*);\n"
                        + "void f(int32_t arr[16]) {\n"
                        + "    g(arr);\n"
                        + "}\n"));
    }

    @Test
    void arrayDecayInArg_flagsAnArrayArgumentPassedToAPointerToARow() {
        assertEquals(1, count(new ArrayDecayInArgChecker(),
                "void g(int (*p)[3]);\n"
                        + "void f() {\n"
                        + "    int a[2][3];\n"
                        + "    g(a);\n"
                        + "}\n"));
    }

    @Test
    void arrayDecayInArg_silentWhenTheParameterBindsTheArrayByReference() {
        assertEquals(0, count(new ArrayDecayInArgChecker(),
                "void g(int (&r)[3]);\n"
                        + "void f() {\n"
                        + "    int a[3];\n"
                        + "    g(a);\n"
                        + "}\n"));
    }

    @Test
    void arrayDecayInArg_silentWhenTheArgumentIsAlreadyAPointer() {
        assertEquals(0, count(new ArrayDecayInArgChecker(),
                "void g(int*);\n"
                        + "void f() {\n"
                        + "    int a[3];\n"
                        + "    int* p = a;\n"
                        + "    g(p);\n"
                        + "}\n"));
    }

    @Test
    void arrayDecayInArg_silentOnAStringLiteralArgument() {
        assertEquals(0, count(new ArrayDecayInArgChecker(),
                "void g(const char*);\n"
                        + "void f() {\n"
                        + "    g(\"text\");\n"
                        + "}\n"));
    }

    @Test
    void arrayDecayInArg_silentWhenTheCalleeIsNotVisible() {
        assertEquals(0, count(new ArrayDecayInArgChecker(),
                "void f() {\n"
                        + "    int a[3];\n"
                        + "    g(a);\n"
                        + "}\n"));
    }

    @Test
    void arrayDecayInArg_matchesMisraExample() throws IOException {
        String src = example("7.11.2");
        List<Finding> findings = run(new ArrayDecayInArgChecker(), src);
        assertEquals(1, findings.size(),
                "the file passes one array to a function that takes a pointer "
                        + ":: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── implicit-conversion-from-bool ───────────────────────

    @Test
    void implicitConversionFromBool_flagsABoolInitialisingAnInteger() {
        assertEquals(1, count(new ImplicitConversionFromBoolChecker(),
                "void f(bool b) {\n"
                        + "    int32_t x = b;\n"
                        + "    (void)x;\n"
                        + "}\n"));
    }

    @Test
    void implicitConversionFromBool_flagsABoolPassedToAnIntegerParameter() {
        assertEquals(1, count(new ImplicitConversionFromBoolChecker(),
                "void takes_int(int32_t x);\n"
                        + "void f(bool b) {\n"
                        + "    takes_int(b);\n"
                        + "}\n"));
    }

    @Test
    void implicitConversionFromBool_silentOnAConditionalExpression() {
        assertEquals(0, count(new ImplicitConversionFromBoolChecker(),
                "void f(bool b) {\n"
                        + "    int32_t x = b ? 1 : 0;\n"
                        + "    (void)x;\n"
                        + "}\n"));
    }

    @Test
    void implicitConversionFromBool_silentOnABoolInitialisingABool() {
        assertEquals(0, count(new ImplicitConversionFromBoolChecker(),
                "void f(bool b) {\n"
                        + "    bool x = b;\n"
                        + "    (void)x;\n"
                        + "}\n"));
    }

    @Test
    void implicitConversionFromBool_silentOnAQualifiedBool() {
        assertEquals(0, count(new ImplicitConversionFromBoolChecker(),
                "void f(bool b) {\n"
                        + "    constexpr bool x = b;\n"
                        + "    const bool y = b;\n"
                        + "    (void)x;\n"
                        + "    (void)y;\n"
                        + "}\n"));
    }

    @Test
    void implicitConversionFromBool_silentWhenTheCalleeIsNotVisible() {
        assertEquals(0, count(new ImplicitConversionFromBoolChecker(),
                "void f(bool b) {\n"
                        + "    takes_int(b);\n"
                        + "}\n"));
    }

    @Test
    void implicitConversionFromBool_matchesMisraExample() throws IOException {
        String src = example("7.0.1");
        List<Finding> findings = run(new ImplicitConversionFromBoolChecker(), src);
        assertEquals(2, findings.size(),
                "the file converts a bool twice: into a variable and into an "
                        + "argument :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────────── helpers ───────────────────────────

    /**
     * Assert that no finding landed on a line that the example file marks
     * as compliant.
     */
    private static void assertNoFindingOnCompliantLine(List<Finding> findings, String source) {
        Set<Integer> compliant = MisraBaseline.compliantLines(source);
        for (Finding finding : findings) {
            SourceLocation location = finding.location();
            assertNotNull(location, "finding without a location: " + finding);
            int line = location.startLine();
            assertTrue(!compliant.contains(line),
                    "finding on a compliant line " + line + ": " + finding.message());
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
