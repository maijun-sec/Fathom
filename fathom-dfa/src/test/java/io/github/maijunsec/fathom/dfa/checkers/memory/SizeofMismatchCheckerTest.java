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

import static org.junit.jupiter.api.Assertions.assertEquals;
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
        void doesNotReportMemcpyWithALiteralByteCount() {
            // R330: this assertion used to expect a finding, and it
            // was wrong in the same way the rule was.  A copy length
            // is a BYTE COUNT; the width of the pointer is a TYPE
            // WIDTH.  Comparing the two made the rule fire here - on
            // a perfectly ordinary copy of four bytes - and stay
            // silent on `memcpy(buf, p, sizeof(p))`, which is the
            // shape it was written for.  R330 compares the size
            // argument with the SIZE OF THE POINTER'S DATA, and only
            // when the size argument really came from a `sizeof` on a
            // pointer type.
            String src = """
                    #include <string.h>
                    struct S { int x; int y; int z; };
                    void test(struct S *p, void *buf) {
                        memcpy(buf, p, 4);  // four bytes - a byte count
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_literal4.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "memcpy with a literal byte count should be silent, got " + findings);
        }

        @Test
        void reportsMemcpyWithSizeofPointer() {
            // R330: the shape the rule is about - the copy is sized
            // after the POINTER, so it reads eight bytes out of a
            // ONE-byte object.
            //
            // R330 fixup: the first version of this case used a
            // `struct S *` with three ints - twelve bytes of data - and
            // expected a finding there.  That was the same mistake the
            // rule used to make, in the opposite direction: the rule
            // reports when the data behind the pointer is SMALLER than
            // the pointer, and twelve bytes are not smaller than eight.
            // Counting the pointer instead of a twelve-byte object
            // copies LESS than the object - there is no overflow, so
            // the rule stays quiet there on purpose.
            String src = """
                    #include <string.h>
                    void test(char *p, void *buf) {
                        memcpy(buf, p, sizeof(p));  // BUG: should be sizeof(*p) = 1
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_sizeof_pointer.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on memcpy with sizeof(p), got " + findings);
        }

        @Test
        void doesNotReportWhenTheDataIsNotSmallerThanThePointer() {
            // The other half of the rule, pinned so that a later
            // "anything with sizeof(ptr) is a bug" reading cannot slip
            // in: when the data behind the pointer is at least as big as
            // the pointer, taking the pointer's size copies no more than
            // the data - there is nothing to overflow.
            String src = """
                    #include <string.h>
                    struct S { int x; int y; int z; };
                    void test(struct S *p, void *buf) {
                        memcpy(buf, p, sizeof(p));  // eight bytes out of twelve
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_sizeof_pointer_big_data.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "memcpy with sizeof(p) over data that is not smaller "
                    + "than the pointer should be silent, got " + findings);
        }

        @Test
        void doesNotReportMemcpyWithSizeofData() {
            // The correct form: the size of the data, not of the
            // pointer.
            String src = """
                    #include <string.h>
                    struct S { int x; int y; int z; };
                    void test(struct S *p, void *buf) {
                        memcpy(buf, p, sizeof(*p));
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_sizeof_data.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "memcpy with sizeof(*p) should be silent, got " + findings);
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
    @DisplayName("R331: the copy shape - what is being copied decides")
    class CopyShape {

        @Test
        void doesNotReportWhenAPointerIsCopied() {
            // R331: the size argument is eight bytes and it is RIGHT:
            // what the copy reads is a POINTER, so one element of the
            // copied operand is eight bytes wide.
            //
            // R330 reported this - it asked the size constant alone,
            // and the constant could not say whether the copy reads a
            // pointer or the data behind one.
            String src = """
                    #include <string.h>
                    void test(char *dst, char *p) {
                        memcpy(dst, &p, sizeof(p));  // copies one pointer
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_copy_pointer.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "copying a pointer with sizeof(p) should be silent, got " + findings);
        }

        @Test
        void reportsWhenTheDataBehindAPointerIsCopied() {
            // The other half: the same eight bytes, but the copy
            // reads the DATA behind the pointer, whose element is one
            // byte - so eight bytes is eight too many.
            String src = """
                    #include <string.h>
                    void test(char *buf, char *src) {
                        memcpy(buf, src, sizeof(src));  // BUG: should be sizeof(*src) = 1
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_copy_data.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on memcpy with sizeof(src), got " + findings);
        }

        @Test
        void reportsWhenFourByteElementsAreCopied() {
            // The element size is not always a byte - four bytes of
            // int are still less than the eight bytes the size
            // argument asks for.
            String src = """
                    #include <string.h>
                    void test(char *buf, int *isrc) {
                        memcpy(buf, isrc, sizeof(isrc));  // BUG: should be sizeof(*isrc) = 4
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_copy_int_data.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on memcpy with sizeof(isrc), got " + findings);
        }

        @Test
        void reportsMemsetIntoTheDataBehindAPointer() {
            // A memset writes into its DESTINATION - so the element
            // is the destination's element, not a source's.
            String src = """
                    #include <string.h>
                    void test(char *p) {
                        memset(p, 0, sizeof(p));  // BUG: writes eight bytes into one
                    }
                    """;
            List<Finding> findings = run(src, "memset_data_behind_pointer.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on memset with sizeof(p), got " + findings);
        }

        @Test
        void doesNotReportWhenTheWholeArrayIsCopied() {
            // R331: the copy reads the WHOLE array, so the size it is
            // measured against is the array's own size - and
            // sizeof(arr) is exactly that.  R330 reported this shape:
            // it asked the size constant alone, and the constant could
            // not say that the copy reads an array.
            String src = """
                    #include <string.h>
                    void test(char *buf) {
                        char arr[8];
                        memcpy(buf, arr, sizeof(arr));
                    }
                    """;
            List<Finding> findings = run(src, "memcpy_whole_array.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "copying a whole array with sizeof(arr) should be silent, got " + findings);
        }

        @Test
        void doesNotReportMemsetIntoAPointerSlot() {
            // The same call with a destination that IS a pointer slot:
            // eight bytes is exactly the slot.
            String src = """
                    #include <string.h>
                    void test(char **pp) {
                        memset(pp, 0, sizeof(pp));  // zeroes one pointer
                    }
                    """;
            List<Finding> findings = run(src, "memset_pointer_slot.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "memset of a pointer slot with sizeof(pp) should be silent, got " + findings);
        }
    }

    @Nested
    @DisplayName("memset size argument")
    class MemsetSize {

        @Test
        void doesNotReportMemsetWithALiteralByteCount() {
            // R330: like the memcpy case above - a memset length is a
            // BYTE COUNT, and four bytes of an int array is a normal
            // thing to write.  The old assertion expected a finding
            // because the rule compared that count with the width of
            // the pointer.
            String src = """
                    #include <string.h>
                    void test(int *p) {
                        memset(p, 0, 4);  // four bytes
                    }
                    """;
            List<Finding> findings = run(src, "memset_literal4.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "memset with a literal byte count should be silent, got " + findings);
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

        @Test
        void reportsCallocWithSizeofPointer() {
            // R330: the element size is the size of the POINTER, so
            // every element is eight bytes wide although the data
            // behind it is one byte.  The size argument of calloc is
            // the SECOND one - the rule used to look at the count.
            String src = """
                    #include <stdlib.h>
                    void test(int n) {
                        char *p = (char *)calloc(n, sizeof(p));
                    }
                    """;
            List<Finding> findings = run(src, "calloc_sizeof_pointer.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on calloc with sizeof(p), got " + findings);
        }

        @Test
        void reportsMallocWithSizeofPointer() {
            // R330: the allocation is sized after the pointer.
            String src = """
                    #include <stdlib.h>
                    void test(void) {
                        char *p = (char *)malloc(sizeof(p));
                    }
                    """;
            List<Finding> findings = run(src, "malloc_sizeof_pointer.c");
            assertFalse(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "expected SIZEOF_MISMATCH on malloc with sizeof(p), got " + findings);
        }

        @Test
        void doesNotReportMallocWithSizeofData() {
            // The correct form.
            String src = """
                    #include <stdlib.h>
                    void test(void) {
                        char *p = (char *)malloc(sizeof(*p));
                    }
                    """;
            List<Finding> findings = run(src, "malloc_sizeof_data.c");
            assertTrue(filterByKind(findings, Finding.Kind.SIZEOF_MISMATCH).isEmpty(),
                    "malloc with sizeof(*p) should be silent, got " + findings);
        }
    }
}
