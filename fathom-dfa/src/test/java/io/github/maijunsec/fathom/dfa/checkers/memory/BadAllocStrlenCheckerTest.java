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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import static org.junit.jupiter.api.Assertions.assertFalse;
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
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R118-2: BAD_ALLOC_STRLEN (CWE-131/467).
 *
 * <p>Each test runs a small C source through the
 * {@link BadAllocStrlenChecker} and asserts which findings are
 * emitted. Test sources are hand-crafted to exercise the canonical
 * "off-by-one in the size argument of an allocation site" pattern.</p>
 */
public class BadAllocStrlenCheckerTest {

    private static List<Finding> run(String source, String filename) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(source));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        String tuKey = "/test/" + filename;
        store.register(prog, tuKey);
        FindingReporter reporter = new FindingReporter();
        AnalysisEngine engine = new AnalysisEngine(store,
                DefaultCheckerRegistry.r118Only(),
                reporter, new SymbolicInterpreter(),
                new GlobalCallGraphBuilder(store).build());
        engine.run();
        return reporter.findings();
    }

    private static List<Finding> filterByKind(List<Finding> all, Finding.Kind kind) {
        return all.stream()
                .filter(f -> f.kind() == kind)
                .collect(Collectors.toList());
    }

    @Nested
    @DisplayName("malloc with strlen(p+1)")
    class MallocStrlenPlusOne {

        @Test
        void reportsMallocStrlenPlusOne() {
            // The classic the reference tool example: the developer meant
            // strlen(p)+1 (the +1 for the null terminator), but
            // they wrote strlen(p+1) which counts one byte short.
            String src = """
                    #include <string.h>
                    #include <stdlib.h>
                    void test(char *p) {
                        char *q = (char *)malloc(strlen(p+1));  // BUG
                    }
                    """;
            List<Finding> findings = run(src, "malloc_strlen_p_plus1.c");
            assertFalse(filterByKind(findings, Finding.Kind.BAD_ALLOC_STRLEN).isEmpty(),
                    "expected BAD_ALLOC_STRLEN on malloc(strlen(p+1)), got " + findings);
        }

        @Test
        void doesNotReportMallocStrlenPlusOneLiteral() {
            // The correct form: strlen(p)+1 is the right pattern.
            String src = """
                    #include <string.h>
                    #include <stdlib.h>
                    void test(char *p) {
                        char *q = (char *)malloc(strlen(p)+1);  // OK
                    }
                    """;
            List<Finding> findings = run(src, "malloc_strlen_p_correct.c");
            assertTrue(filterByKind(findings, Finding.Kind.BAD_ALLOC_STRLEN).isEmpty(),
                    "malloc(strlen(p)+1) is correct and should be silent, got " + findings);
        }
    }

    @Nested
    @DisplayName("strdup-style helpers")
    class StrdupStyle {

        @Test
        void doesNotReportStrdup() {
            // strdup is a single-arg allocator. Its argument is
            // a source pointer, not a size, so it should not be
            // reported.
            String src = """
                    #include <string.h>
                    void test(char *p) {
                        char *q = strdup(p);
                    }
                    """;
            List<Finding> findings = run(src, "strdup_ok.c");
            assertTrue(filterByKind(findings, Finding.Kind.BAD_ALLOC_STRLEN).isEmpty(),
                    "strdup is not in the size-arg list, got " + findings);
        }
    }

    @Nested
    @DisplayName("calloc element size")
    class CallocElemSize {

        @Test
        void reportsCallocStrlenPlusOne() {
            String src = """
                    #include <string.h>
                    #include <stdlib.h>
                    void test(int n, char *p) {
                        char **arr = (char **)calloc(n, strlen(p+1));
                    }
                    """;
            List<Finding> findings = run(src, "calloc_strlen_p_plus1.c");
            assertFalse(filterByKind(findings, Finding.Kind.BAD_ALLOC_STRLEN).isEmpty(),
                    "expected BAD_ALLOC_STRLEN on calloc(n, strlen(p+1)), got " + findings);
        }
    }
}
