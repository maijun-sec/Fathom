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
 * Tests for the rule that judges MISRA C++:2023 clause 0.2.4 and for the
 * rule that judges clause 21.2.2.
 *
 * <p>Clause 0.2.4 asks that a function with limited visibility be used at
 * least once. A function in an anonymous namespace has the same limited
 * visibility as a {@code static} one, so the rule that judges the clause has
 * to look at both forms.</p>
 *
 * <p>Clause 21.2.2 forbids the string handling functions of
 * {@code <cstring>}. The rule reports a call by the name the callee is
 * written with, because the corpus is parsed without an include path and the
 * binding of a call to a function of a header cannot be read.</p>
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * the expected number of findings - and a negative test - a structurally
 * similar snippet that must produce none. The rules that a MISRA C++:2023
 * example file covers are checked against that file as well: the example file
 * marks the non-compliant instances with a "Non-compliant" comment and the
 * compliant ones with a "Compliant" comment; no finding may land on a line
 * that is marked compliant only.</p>
 */
class CStringAndUnusedFunctionRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── unused function ───────────────────────

    @Test
    void unusedFunction_flagsStaticFunctionThatIsNeverCalled() {
        assertEquals(1, count(new UnusedFunctionChecker(),
                "static void helper() { }"));
    }

    @Test
    void unusedFunction_flagsFunctionInAnAnonymousNamespaceThatIsNeverCalled() {
        assertEquals(1, count(new UnusedFunctionChecker(),
                "namespace {\n"
                        + "    int helper() { return 1; }\n"
                        + "}"));
    }

    @Test
    void unusedFunction_flagsTwoFunctionsInAnonymousNamespacesThatAreNeverCalled() {
        assertEquals(2, count(new UnusedFunctionChecker(),
                "namespace {\n"
                        + "    int first() { return 1; }\n"
                        + "}\n"
                        + "namespace {\n"
                        + "    int second() { return 2; }\n"
                        + "}"));
    }

    @Test
    void unusedFunction_silentOnFunctionInAnAnonymousNamespaceThatIsCalled() {
        assertEquals(0, count(new UnusedFunctionChecker(),
                "namespace {\n"
                        + "    int helper() { return 1; }\n"
                        + "}\n"
                        + "int caller() { return helper(); }"));
    }

    @Test
    void unusedFunction_silentOnFunctionAtFileScopeThatIsNeverCalled() {
        assertEquals(0, count(new UnusedFunctionChecker(),
                "int helper() { return 1; }"));
    }

    @Test
    void unusedFunction_silentOnFunctionInANamedNamespace() {
        assertEquals(0, count(new UnusedFunctionChecker(),
                "namespace app {\n"
                        + "    int helper() { return 1; }\n"
                        + "}"));
    }

    @Test
    void unusedFunction_matchesMisraExample() throws IOException {
        String src = example("0.2.4");
        List<Finding> findings = run(new UnusedFunctionChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one helper that is never called, and it is in "
                        + "an anonymous namespace :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── string handling function ───────────────────────

    @Test
    void cstringFunctionUsed_flagsStrcmpCall() {
        assertEquals(1, count(new CStringFunctionUsedChecker(),
                "int compare(const char* a, const char* b) { return strcmp(a, b); }"));
    }

    @Test
    void cstringFunctionUsed_flagsStrlenCall() {
        assertEquals(1, count(new CStringFunctionUsedChecker(),
                "int length(const char* a) { return strlen(a); }"));
    }

    @Test
    void cstringFunctionUsed_flagsEveryStringHandlingCall() {
        assertEquals(2, count(new CStringFunctionUsedChecker(),
                "int run(const char* a, const char* b) {\n"
                        + "    int n = strlen(a);\n"
                        + "    return strcmp(a, b) + n;\n"
                        + "}"));
    }

    @Test
    void cstringFunctionUsed_silentOnAMemberCallOfTheStandardString() {
        assertEquals(0, count(new CStringFunctionUsedChecker(),
                "int compare(const std::string& a, const std::string& b) {\n"
                        + "    return a.compare(b);\n"
                        + "}"));
    }

    @Test
    void cstringFunctionUsed_silentOnStrtokBecauseAnotherRuleReportsIt() {
        assertEquals(0, count(new CStringFunctionUsedChecker(),
                "void split(char* text) { (void)strtok(text, \",\"); }"));
    }

    @Test
    void cstringFunctionUsed_silentOnAMemoryFunction() {
        assertEquals(0, count(new CStringFunctionUsedChecker(),
                "void copy(void* to, const void* from, unsigned long n) {\n"
                        + "    (void)memcpy(to, from, n);\n"
                        + "}"));
    }

    @Test
    void cstringFunctionUsed_matchesMisraExample() throws IOException {
        String src = example("21.2.2");
        List<Finding> findings = run(new CStringFunctionUsedChecker(), src);
        assertEquals(1, findings.size(),
                "the file holds one call to a string handling function :: "
                        + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────────── helpers ───────────────────────────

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
