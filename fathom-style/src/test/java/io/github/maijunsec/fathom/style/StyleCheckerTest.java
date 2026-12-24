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
package io.github.maijunsec.fathom.style;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;
import io.github.maijunsec.fathom.style.checks.CinUnboundedChecker;

/**
 * End-to-end tests for the six style / structural rules that the legacy
 * entry points in this package expose.
 *
 * <p>Each test parses a minimal C program, runs one rule over the parsed
 * translation unit, and checks the findings. The findings are attributed by
 * rule id: the rule id is the content-derived name of the rule
 * ({@code "dangerous-function"}), and the rule kind no longer says which
 * rule produced a finding - one kind covers every AST rule.</p>
 *
 * <p>The rules themselves live in {@code io.github.maijunsec.fathom.style.checks}; the
 * classes in this package are the legacy entry points, and the tests go
 * through them on purpose: that is the shape a caller of the old API
 * still uses.</p>
 */
class StyleCheckerTest {

    /** A rule that can be run over one translation unit. */
    @FunctionalInterface
    private interface RuleRunner {
        int run(IASTTranslationUnit tu, FindingReporter reporter);
    }

    private static IASTTranslationUnit parse(String src) {
        return RuleTestSupport.parse(src);
    }

    private static List<Finding> run(RuleRunner rule, String src) {
        FindingReporter rep = new FindingReporter();
        rule.run(parse(src), rep);
        return rep.findings();
    }

    private static List<Finding> run(DangerousFunctionChecker rule, String src) {
        return run(rule::check, src);
    }

    private static List<Finding> run(ObsoleteFunctionChecker rule, String src) {
        return run(rule::check, src);
    }

    private static List<Finding> run(MissingDefaultCaseChecker rule, String src) {
        return run(rule::check, src);
    }

    private static List<Finding> run(OmittedBreakChecker rule, String src) {
        return run(rule::check, src);
    }

    private static List<Finding> run(UncheckedMallocChecker rule, String src) {
        return run(rule::check, src);
    }

    private static List<Finding> run(InfiniteLoopChecker rule, String src) {
        return run(rule::check, src);
    }

    // ─────────────────────── dangerous-function ───────────────────────

    @Test
    void dangerousFunction_flagsStrcpy() {
        String src = """
                #include <string.h>
                void bad(char *dst, const char *src) {
                    strcpy(dst, src);
                }
                """;
        List<Finding> f = run(new DangerousFunctionChecker(), src);
        assertEquals(1, f.size());
        assertEquals("dangerous-function", f.get(0).ruleId());
        assertTrue(f.get(0).message().contains("strcpy"));
    }

    @Test
    void dangerousFunction_flagsGets() {
        String src = """
                #include <stdio.h>
                void bad(void) { gets((char *){0}); }
                """;
        List<Finding> f = run(new DangerousFunctionChecker(), src);
        assertEquals(1, f.size());
        assertTrue(f.get(0).message().contains("gets"));
    }

    @Test
    void dangerousFunction_silentOnSafeFunction() {
        String src = """
                #include <string.h>
                void good(char *dst, const char *src, size_t n) {
                    strncpy(dst, src, n);
                }
                """;
        assertTrue(run(new DangerousFunctionChecker(), src).isEmpty());
    }

    // ─────────────────────── cin-unbounded ───────────────────────

    @Test
    void cinUnbounded_flagsUnboundedExtraction() {
        String src = """
                #include <iostream>
                using namespace std;
                namespace Example {
                void bad() {
                    char buf[10];
                    cin >> buf;
                }
                }
                """;
        List<Finding> f = RuleTestSupport.run(new CinUnboundedChecker(), src);
        assertEquals(1, f.size());
        assertEquals("cin-unbounded", f.get(0).ruleId());
        assertTrue(f.get(0).message().contains("cin.width"));
    }

    @Test
    void cinUnbounded_silentOnWidthBoundedExtraction() {
        String src = """
                #include <iostream>
                using namespace std;
                namespace Example {
                void good() {
                    char buf[10];
                    cin.width(10);
                    cin >> buf;
                }
                }
                """;
        assertTrue(RuleTestSupport.run(new CinUnboundedChecker(), src).isEmpty());
    }

    // ─────────────────────── obsolete-function ───────────────────────

    @Test
    void obsoleteFunction_flagsBzero() {
        String src = """
                #include <string.h>
                void bad(void *p, size_t n) { bzero(p, n); }
                """;
        List<Finding> f = run(new ObsoleteFunctionChecker(), src);
        assertEquals(1, f.size());
        assertEquals("obsolete-function", f.get(0).ruleId());
        assertTrue(f.get(0).message().contains("bzero"));
    }

    @Test
    void obsoleteFunction_silentOnMemset() {
        String src = """
                #include <string.h>
                void good(void *p, size_t n) { memset(p, 0, n); }
                """;
        assertTrue(run(new ObsoleteFunctionChecker(), src).isEmpty());
    }

    // ─────────────────────── missing-default-case ───────────────────────

    @Test
    void missingDefaultCase_flagsSwitchWithoutDefault() {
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
        assertEquals("missing-default-case", f.get(0).ruleId());
    }

    @Test
    void missingDefaultCase_silentWhenDefaultPresent() {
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

    // ─────────────────────── omitted-break ───────────────────────

    @Test
    void omittedBreak_flagsFallThrough() {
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
        assertEquals("omitted-break", f.get(0).ruleId());
    }

    @Test
    void omittedBreak_silentWhenCaseEndsWithBreak() {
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
    void omittedBreak_silentOnIntentionalEmptyFallThrough() {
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

    // ─────────────────────── unchecked-malloc ───────────────────────

    @Test
    void uncheckedMalloc_flagsUncheckedMalloc() {
        String src = """
                #include <stdlib.h>
                void bad(void) {
                    char *p = (char *)malloc(10);
                    p[0] = 'x';
                }
                """;
        List<Finding> f = run(new UncheckedMallocChecker(), src);
        assertEquals(1, f.size());
        assertEquals("unchecked-malloc", f.get(0).ruleId());
    }

    @Test
    void uncheckedMalloc_silentOnCheckedMalloc() {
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

    // ─────────────────────── infinite-loop ───────────────────────

    @Test
    void infiniteLoop_flagsForEverWithNoBreak() {
        String src = """
                void bad(void) {
                    for (;;) { foo(); }
                }
                void foo(void) {}
                """;
        List<Finding> f = run(new InfiniteLoopChecker(), src);
        assertEquals(1, f.size());
        assertEquals("infinite-loop", f.get(0).ruleId());
    }

    @Test
    void infiniteLoop_silentWhenLoopHasBreak() {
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

    // ─────────────────────── registry ───────────────────────

    /**
     * The legacy entry points must not be registered as rules.
     *
     * <p>The registry scans the whole {@code io.github.maijunsec.fathom.style} tree and keys
     * the rules it finds by their simple class name. A legacy entry point
     * that implemented the rule interface would therefore shadow the real
     * rule of the same name, and the findings would be reported twice.</p>
     */
    @Test
    void legacyEntryPointsAreNotRegisteredAsRules() {
        Set<String> registered = new AstCheckerRegistry().builtins().all().stream()
                .map(rule -> rule.getClass().getName())
                .collect(Collectors.toSet());
        for (String facade : List.of(
                "io.github.maijunsec.fathom.style.DangerousFunctionChecker",
                "io.github.maijunsec.fathom.style.ObsoleteFunctionChecker",
                "io.github.maijunsec.fathom.style.MissingDefaultCaseChecker",
                "io.github.maijunsec.fathom.style.OmittedBreakChecker",
                "io.github.maijunsec.fathom.style.UncheckedMallocChecker",
                "io.github.maijunsec.fathom.style.InfiniteLoopChecker")) {
            assertFalse(registered.contains(facade),
                    facade + " is registered as a rule and would double-report");
        }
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
        // and the omitted break. The for(;;) is missing here so
        // the infinite-loop rule shouldn't fire.
        List<Finding> f = rep.findings();
        assertTrue(f.size() >= 2,
                "expected at least 2 findings, got " + f.size());
        Set<String> ruleIds = f.stream()
                .map(Finding::ruleId)
                .collect(Collectors.toSet());
        assertTrue(ruleIds.contains("unchecked-malloc"),
                "expected an unchecked-malloc finding, got " + ruleIds);
        assertTrue(ruleIds.contains("omitted-break"),
                "expected an omitted-break finding, got " + ruleIds);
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
