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
package org.fathom.dfa.checkers.memory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.Collectors;

import org.fathom.dfa.analyze.AnalysisEngine;
import org.fathom.dfa.cg.GlobalCallGraphBuilder;
import org.fathom.dfa.solver.SymbolicInterpreter;
import org.fathom.dfa.store.InMemoryGlobalTACStore;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.TacDemo;
import org.fathom.tac.ir.TacProgram;
import org.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R118-1: code-quality checker for SIZEOF_MISMATCH (CWE-467).
 *
 * <p>Each test runs a small C source through the
 * {@link SizeofMismatchChecker} and asserts which findings are
 * emitted. Test sources are hand-crafted to exercise the canonical
 * pattern: a {@code memcpy} / {@code memset} / {@code calloc} /
 * {@code realloc} with a literal size argument that disagrees with
 * the source/destination operand type.</p>
 */
public class SizeofMismatchCheckerTest {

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
    @DisplayName("memcpy / memmove size argument")
    class MemcpySize {

        @Test
        void reportsMemcpyWithPointerSizeLiteral() {
            // The "classic" the reference tool example: sizeof(ptr) on a 64-bit
            // platform is 8, but the developer usually means
            // sizeof(*ptr) (the pointed-to struct's size). Here we
            // simulate that by passing a literal 4 (int width) where
            // the actual source/destination type is a pointer.
            String src = """
                    #include <string.h>
                    struct S { int x; int y; int z; };
                    void test(struct S *p, void *buf) {
                        memcpy(buf, p, 4);  // BUG: should be sizeof(*p) = 12
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_literal4.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on memcpy with literal 4 (pointer width 8), got " + findings);
        }

        @Test
        void doesNotReportWhenLiteralMatchesPointerWidth() {
            String src = """
                    #include <string.h>
                    void test(void *dst, const void *src) {
                        memcpy(dst, src, 8);  // 8 = pointer width on LP64
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_literal8.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "memcpy with literal matching pointer width should be silent, got " + findings);
        }
    }

    @Nested
    @DisplayName("memset size argument")
    class MemsetSize {

        @Test
        void reportsMemsetWithMismatchedSize() {
            String src = """
                    #include <string.h>
                    void test(int *p) {
                        memset(p, 0, 4);  // BUG: pointer = 8, not 4
                    }
                    """;
            List<Finding> findings = run(src, "memset_literal4.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on memset with literal 4, got " + findings);
        }
    }

    @Nested
    @DisplayName("calloc / realloc size argument")
    class AllocSize {

        @Test
        void reportsCallocWithSmallElementSize() {
            String src = """
                    #include <stdlib.h>
                    void test(int n) {
                        int *p = (int *)calloc(n, 4);  // 4 = int width, OK
                    }
                    """;
            // This case should NOT report (literal 4 matches int
            // width 4).
            List<Finding> findings = run(src, "calloc_int.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "calloc with literal 4 (= int width) should be silent, got " + findings);
        }
    }
}
