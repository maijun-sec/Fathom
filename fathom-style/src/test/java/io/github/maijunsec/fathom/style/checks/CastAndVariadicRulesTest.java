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
 * Tests for the rules about casts and about the variadic argument header.
 *
 * <p>Every rule gets a positive test - a snippet that must produce exactly
 * the expected number of findings - and a negative test - a structurally
 * similar snippet that must produce none.</p>
 *
 * <p>The rules that a MISRA C++:2023 example file covers are checked
 * against that file as well: the example file marks the non-compliant
 * instances with a "Non-compliant" comment and the compliant ones with a
 * "Compliant" comment; no finding may land on a line that is marked
 * compliant only.</p>
 */
class CastAndVariadicRulesTest {

    /** The directory that holds the MISRA C++:2023 example files. */
    private static final Path EXAMPLES = Paths.get(
            "D:\\work\\workspace\\idea\\engine\\Fathom",
            "fathom-rules", "docs", "misra-cpp-2023", "testcases");

    private static String example(String section) throws IOException {
        return Files.readString(EXAMPLES.resolve(section + ".cpp"));
    }

    // ─────────────────────── function pointer cast ───────────────────────

    @Test
    void functionPointerCast_flagsACastFromAFunctionPointerToAnObjectPointer() {
        assertEquals(1, count(new FunctionPointerCastChecker(), """
                void f(int32_t) {}
                void g() {
                    void* p = reinterpret_cast<void*>(&f);
                    (void)p;
                }
                """));
    }

    @Test
    void functionPointerCast_flagsACastFromAnObjectPointerToAFunctionPointer() {
        assertEquals(1, count(new FunctionPointerCastChecker(), """
                void f(int* p) {
                    void (*b)(int) = reinterpret_cast<void(*)(int)>(p);
                    b = nullptr;
                }
                """));
    }

    @Test
    void functionPointerCast_flagsACastFromAFunctionPointerToAnInteger() {
        assertEquals(1, count(new FunctionPointerCastChecker(), """
                void f(int32_t) {}
                void g() {
                    int32_t i = reinterpret_cast<int32_t>(&f);
                    (void)i;
                }
                """));
    }

    @Test
    void functionPointerCast_silentOnACastBetweenTwoObjectPointers() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                void f(int* p) {
                    void* q = reinterpret_cast<void*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    void functionPointerCast_silentOnACastBetweenTwoFunctionPointers() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                void f() {
                    void (*a)(int) = nullptr;
                    void (*b)(double) = reinterpret_cast<void(*)(double)>(a);
                    b = nullptr;
                }
                """));
    }

    @Test
    void functionPointerCast_silentOnACastThatDoesNotInvolveAPointer() {
        assertEquals(0, count(new FunctionPointerCastChecker(), """
                void f(double d) {
                    int i = static_cast<int>(d);
                    (void)i;
                }
                """));
    }

    @Test
    void functionPointerCast_matchesMisraExample() throws IOException {
        String src = example("8.2.4");
        List<Finding> findings = run(new FunctionPointerCastChecker(), src);
        assertEquals(1, findings.size(),
                "the file casts a function pointer to void* :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── pointer to integer cast ───────────────────────

    @Test
    void pointerToIntegerCast_flagsACastToAStandardIntegerType() {
        assertEquals(1, count(new PointerToIntegerCastChecker(), """
                void f(int32_t* p) {
                    int32_t i = reinterpret_cast<int32_t>(p);
                    (void)i;
                }
                """));
    }

    @Test
    void pointerToIntegerCast_flagsACastToABuiltInIntegerType() {
        assertEquals(1, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    int i = static_cast<int>(p);
                    (void)i;
                }
                """));
    }

    @Test
    void pointerToIntegerCast_flagsACastToAnUnsignedIntegerType() {
        assertEquals(1, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    unsigned long u = reinterpret_cast<unsigned long>(p);
                    (void)u;
                }
                """));
    }

    @Test
    void pointerToIntegerCast_silentOnACastToAPointerSizedIntegerType() {
        assertEquals(0, count(new PointerToIntegerCastChecker(), """
                void f(int32_t* p) {
                    std::uintptr_t u = reinterpret_cast<std::uintptr_t>(p);
                    (void)u;
                }
                """));
    }

    @Test
    void pointerToIntegerCast_silentOnACastToAnObjectPointer() {
        assertEquals(0, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    void* q = reinterpret_cast<void*>(p);
                    (void)q;
                }
                """));
    }

    @Test
    void pointerToIntegerCast_silentOnACastToAFloatingPointType() {
        assertEquals(0, count(new PointerToIntegerCastChecker(), """
                void f(int* p) {
                    double d = reinterpret_cast<double>(p);
                    (void)d;
                }
                """));
    }

    @Test
    void pointerToIntegerCast_silentWhenTheSourceIsNotAPointer() {
        assertEquals(0, count(new PointerToIntegerCastChecker(), """
                void f(double d) {
                    int i = static_cast<int>(d);
                    (void)i;
                }
                """));
    }

    @Test
    void pointerToIntegerCast_matchesMisraExample() throws IOException {
        String src = example("8.2.7");
        List<Finding> findings = run(new PointerToIntegerCastChecker(), src);
        assertEquals(1, findings.size(),
                "the file casts a pointer to int32_t :: " + messages(findings));
        assertNoFindingOnCompliantLine(findings, src);
    }

    // ─────────────────────── variadic argument header ───────────────────────

    @Test
    void variadicArgsUsed_flagsACallToVaStart() {
        assertEquals(1, count(new VariadicArgsUsedChecker(), """
                void f(int32_t n, ...) {
                    va_start(ap, n);
                }
                """));
    }

    @Test
    void variadicArgsUsed_flagsACallToVaArg() {
        assertEquals(1, count(new VariadicArgsUsedChecker(), """
                void f(int32_t n, ...) {
                    int32_t v = va_arg(ap, int32_t);
                    (void)v;
                }
                """));
    }

    @Test
    void variadicArgsUsed_flagsACallToVaEnd() {
        // The argument is declared first: the parser reads an unknown name in
        // front of a single argument as the type of a declaration.
        assertEquals(1, count(new VariadicArgsUsedChecker(), """
                void f() {
                    int ap = 0;
                    va_end(ap);
                }
                """));
    }

    @Test
    void variadicArgsUsed_flagsTheTypeVaList() {
        assertEquals(1, count(new VariadicArgsUsedChecker(), """
                void f() {
                    va_list ap;
                    (void)ap;
                }
                """));
    }

    @Test
    void variadicArgsUsed_silentOnAVariadicFunctionDefinition() {
        assertEquals(0, count(new VariadicArgsUsedChecker(), """
                void f(int32_t n, ...) {
                    (void)n;
                }
                """));
    }

    @Test
    void variadicArgsUsed_silentOnACallToAnOrdinaryFunction() {
        assertEquals(0, count(new VariadicArgsUsedChecker(), """
                void g(int32_t n);
                void f() {
                    g(1);
                }
                """));
    }

    @Test
    void variadicArgsUsed_silentOnTheIncludeOfTheHeader() {
        assertEquals(0, count(new VariadicArgsUsedChecker(), """
                #include <cstdarg>
                void f(int32_t n, ...) {
                    (void)n;
                }
                """));
    }

    @Test
    void variadicArgsUsed_matchesMisraExample() throws IOException {
        String src = example("21.10.1");
        List<Finding> findings = run(new VariadicArgsUsedChecker(), src);
        assertEquals(4, findings.size(),
                "the file uses the type va_list and the macros va_start, va_arg "
                        + "and va_end :: " + messages(findings));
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
