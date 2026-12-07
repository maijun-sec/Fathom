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
package org.fathom.style;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

import org.fathom.tac.TacDemo;

import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.reporter.Finding.Kind;

/**
 * End-to-end tests for the six style / structural checkers.
 * Each test parses a minimal C program via {@link TacDemo},
 * runs the checker on the resulting {@link IASTTranslationUnit},
 * and checks the emitted findings.
 */
class StyleCheckerTest {

    private static IASTTranslationUnit parse(String src) {
        return TacDemo.parse(src);
    }

    private static List<Finding> run(StyleChecker c, String src) {
        FindingReporter rep = new FindingReporter();
        c.check(parse(src), rep);
        return rep.findings();
    }

    // ─────────────────────── CWE-676 ───────────────────────

    @Test
    void cwe676_flagsStrcpy() {
        String src = """
                #include <string.h>
                void bad(char *dst, const char *src) {
                    strcpy(dst, src);
                }
                """;
        List<Finding> f = run(new DangerousFunctionChecker(), src);
        assertEquals(1, f.size());
        assertEquals(Kind.DANGEROUS_FUNCTION, f.get(0).kind());
        assertTrue(f.get(0).message().contains("strcpy"));
    }

    @Test
    void cwe676_flagsGets() {
        String src = """
                #include <stdio.h>
                void bad(void) { gets((char *){0}); }
                """;
        List<Finding> f = run(new DangerousFunctionChecker(), src);
        assertEquals(1, f.size());
        assertTrue(f.get(0).message().contains("gets"));
    }

    @Test
    void cwe676_silentOnSafeFunction() {
        String src = """
                #include <string.h>
                void good(char *dst, const char *src, size_t n) {
                    strncpy(dst, src, n);
                }
                """;
        assertTrue(run(new DangerousFunctionChecker(), src).isEmpty());
    }

    // ─────────────────────── CWE-676 cin >> ───────────────────────

    @Test
    void cwe676_flagsUnboundedCinExtract() {
        String src = """
                #include <iostream>
                using namespace std;
                namespace CWE676_Use_of_Potentially_Dangerous_Function__basic_01 {
                void bad() {
                    char buf[10];
                    cin >> buf;
                }
                }
                """;
        List<Finding> f = run(new org.fathom.style.checks.CinUnboundedChecker(), src);
        assertEquals(1, f.size());
        assertTrue(f.get(0).message().contains("cin.width"));
    }

    @Test
    void cwe676_silentOnWidthBoundedCinExtract() {
        String src = """
                #include <iostream>
                using namespace std;
                namespace CWE676_Use_of_Potentially_Dangerous_Function__basic_01 {
                void good() {
                    char buf[10];
                    cin.width(10);
                    cin >> buf;
                }
                }
                """;
        assertTrue(run(new org.fathom.style.checks.CinUnboundedChecker(), src).isEmpty());
    }

    // ─────────────────────── CWE-477 ───────────────────────

    @Test
    void cwe477_flagsBzero() {
        String src = """
                #include <string.h>
                void bad(void *p, size_t n) { bzero(p, n); }
                """;
        List<Finding> f = run(new ObsoleteFunctionChecker(), src);
        assertEquals(1, f.size());
        assertEquals(Kind.OBSOLETE_FUNCTION, f.get(0).kind());
        assertTrue(f.get(0).message().contains("bzero"));
    }

    @Test
    void cwe477_silentOnMemset() {
        String src = """
                #include <string.h>
                void good(void *p, size_t n) { memset(p, 0, n); }
                """;
        assertTrue(run(new ObsoleteFunctionChecker(), src).isEmpty());
    }

    // ─────────────────────── CWE-478 ───────────────────────

    @Test
    void cwe478_flagsSwitchWithoutDefault() {
        String src = """
                void bad(int x) {
                    switch (x) {
                        case 1: break;
                        case 2: break;
                    }
                }
                """;
        List<Finding> f = run(new MissingDefaultCaseChecker(), src);
        assertEquals(1, f.size());
        assertEquals(Kind.MISSING_DEFAULT_CASE, f.get(0).kind());
    }

    @Test
    void cwe478_silentWhenDefaultPresent() {
        String src = """
                void good(int x) {
                    switch (x) {
                        case 1: break;
                        default: break;
                    }
                }
                """;
        assertTrue(run(new MissingDefaultCaseChecker(), src).isEmpty());
    }

    // ─────────────────────── CWE-484 ───────────────────────

    @Test
    void cwe484_flagsFallThrough() {
        String src = """
                void bad(int x) {
                    switch (x) {
                        case 1: foo();
                        case 2: break;
                    }
                }
                void foo(void) {}
                """;
        List<Finding> f = run(new OmittedBreakChecker(), src);
        assertEquals(1, f.size());
        assertEquals(Kind.OMITTED_BREAK, f.get(0).kind());
    }

    @Test
    void cwe484_silentWhenCaseEndsWithBreak() {
        String src = """
                void good(int x) {
                    switch (x) {
                        case 1: foo(); break;
                        case 2: break;
                    }
                }
                void foo(void) {}
                """;
        assertTrue(run(new OmittedBreakChecker(), src).isEmpty());
    }

    @Test
    void cwe484_silentOnIntentionalEmptyFallThrough() {
        String src = """
                void good(int x) {
                    switch (x) {
                        case 1:
                        case 2: break;
                    }
                }
                """;
        assertTrue(run(new OmittedBreakChecker(), src).isEmpty());
    }

    // ─────────────────────── CWE-690 ───────────────────────

    @Test
    void cwe690_flagsUncheckedMalloc() {
        String src = """
                #include <stdlib.h>
                void bad(void) {
                    char *p = (char *)malloc(10);
                    p[0] = 'x';
                }
                """;
        List<Finding> f = run(new UncheckedMallocChecker(), src);
        assertEquals(1, f.size());
        assertEquals(Kind.UNCHECKED_MALLOC, f.get(0).kind());
    }

    @Test
    void cwe690_silentOnCheckedMalloc() {
        String src = """
                #include <stdlib.h>
                void good(void) {
                    char *p = (char *)malloc(10);
                    if (p == 0) return;
                    p[0] = 'x';
                }
                """;
        assertTrue(run(new UncheckedMallocChecker(), src).isEmpty());
    }

    // ─────────────────────── CWE-835 ───────────────────────

    @Test
    void cwe835_flagsForTrueWithNoBreak() {
        String src = """
                void bad(void) {
                    for (;;) { foo(); }
                }
                void foo(void) {}
                """;
        List<Finding> f = run(new InfiniteLoopChecker(), src);
        assertEquals(1, f.size());
        assertEquals(Kind.INFINITE_LOOP, f.get(0).kind());
    }

    @Test
    void cwe835_silentWhenLoopHasBreak() {
        String src = """
                void good(int x) {
                    for (;;) {
                        if (x) break;
                        foo();
                    }
                }
                void foo(void) {}
                """;
        assertTrue(run(new InfiniteLoopChecker(), src).isEmpty());
    }

    // ─────────────────────── runner ───────────────────────

    @Test
    void runnerExecutesAllRegisteredCheckers() {
        String src = """
                #include <stdlib.h>
                void bad(int x) {
                    char *p = (char *)malloc(10);
                    p[0] = 'x';
                    switch (x) {
                        case 1: foo();
                        case 2: break;
                    }
                }
                void foo(void) {}
                """;
        FindingReporter rep = new FindingReporter();
        new StyleCheckRunner()
                .withDefaultCheckers()
                .run(parse(src), rep);
        // We expect at least 2 findings: the unchecked malloc
        // (CWE-690) and the omitted break (CWE-484). The for(;;)
        // is missing here so CWE-835 shouldn't fire.
        List<Finding> f = rep.findings();
        assertTrue(f.size() >= 2,
                "expected at least 2 findings, got " + f.size());
        boolean has690 = f.stream()
                .anyMatch(x -> x.kind() == Kind.UNCHECKED_MALLOC);
        boolean has484 = f.stream()
                .anyMatch(x -> x.kind() == Kind.OMITTED_BREAK);
        assertTrue(has690, "expected an UNCHECKED_MALLOC finding");
        assertTrue(has484, "expected an OMITTED_BREAK finding");
    }

    @Test
    void runnerRejectsNullInputs() {
        StyleCheckRunner r = new StyleCheckRunner();
        FindingReporter rep = new FindingReporter();
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> r.run(null, rep),
                "null tu must be rejected");
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> r.run(parse("int main(void){return 0;}"), null),
                "null reporter must be rejected");
    }
}
