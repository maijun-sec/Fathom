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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R301: the capability matrix - every vulnerability class against every
 * analysis dimension.
 *
 * <p>The matrix is the map of what the engine can and cannot do, and a
 * map that is only written down is a map nobody reads twice.  So it is
 * written down as cases: every shape of the matrix has a <em>reporting</em>
 * case and a <em>quiet</em> case, and both are pinned.  The quiet case
 * is the one that matters - a checker that fires on everything passes
 * every reporting case and is wrong about the whole matrix.</p>
 *
 * <p>The dimensions are the ones the analysis has to carry:</p>
 *
 * <ul>
 *   <li><b>local</b> - the defect is in the function that holds the
 *       buffer;</li>
 *   <li><b>cross-proc</b> - the defect is in a helper of the same
 *       translation unit;</li>
 *   <li><b>cross-file</b> - the helper lives in another translation
 *       unit;</li>
 *   <li><b>domain</b> - two callers of one helper, one of them wrong,
 *       and the finding has to land on the wrong one;</li>
 *   <li><b>points-to</b> - the buffer is reached through a pointer;</li>
 *   <li><b>flow-sensitive</b> - the defect sits on one branch.</li>
 * </ul>
 *
 * <p>Every case is one or two translation units, so the whole matrix is
 * a few seconds of engine time - which is the point of keeping it in
 * the suite rather than in a corpus run.</p>
 */
public final class R301CapabilityMatrixCases {

    /** The shape of one matrix cell: the reporting snippet and the quiet one. */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, int reportCount, String reportFunction,
                        String[] quietFiles, int quietCount) { }

    private R301CapabilityMatrixCases() { }

    /** The cells of the matrix. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-119: buffer overflow
        // =====================================================
        out.add(cell("c119-r301-local-store", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  buf[15] = 'x';\n"
                + "}\n"),
                2, null,
                unit("a.c",
                "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  buf[5] = 'x';\n"
                + "}\n"),
                0));

        out.add(cell("c119-r301-local-memcpy", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 5);\n"
                + "}\n"),
                0));

        out.add(cell("c119-r301-heap-malloc", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char src[32];\n"
                + "  memcpy(p, src, 20);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(32);\n"
                + "  char src[32];\n"
                + "  memcpy(p, src, 20);\n"
                + "}\n"),
                0));

        // The helper overflows the buffer the CALLER owns.  The finding
        // belongs to the caller - it is the function that owns the
        // too-small buffer - so the case pins the function too.
        out.add(cell("c119-r301-cross-proc", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  r301_fill(buf);\n"
                + "}\n"),
                1, "r301_f",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  r301_fill(buf);\n"
                + "}\n"),
                0));

        out.add(cell("c119-r301-cross-file", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void r301_fill(char *buf);\n"
                + "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  r301_fill(buf);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"),
                1, "r301_f",
                unit("a.c",
                "extern void r301_fill(char *buf);\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  r301_fill(buf);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"),
                0));

        // Domain sensitivity: one caller owns a 10-byte buffer, the
        // other a 64-byte one.  Only the first is an overflow, and the
        // finding has to land on it.
        out.add(cell("c119-r301-domain", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r301_small(void) {\n"
                + "  char buf[10];\n"
                + "  r301_fill(buf);\n"
                + "}\n"
                + "void r301_big(void) {\n"
                + "  char buf[64];\n"
                + "  r301_fill(buf);\n"
                + "}\n"),
                1, "r301_small",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r301_small(void) {\n"
                + "  char buf[64];\n"
                + "  r301_fill(buf);\n"
                + "}\n"
                + "void r301_big(void) {\n"
                + "  char buf[64];\n"
                + "  r301_fill(buf);\n"
                + "}\n"),
                0));

        // Points-to: the buffer is reached through a pointer, and the
        // helper takes the ADDRESS of that pointer.
        out.add(cell("c119-r301-points-to", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char **pp) {\n"
                + "  char src[32];\n"
                + "  memcpy(*pp, src, 20);\n"
                + "}\n"
                + "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  char *p = buf;\n"
                + "  r301_fill(&p);\n"
                + "}\n"),
                1, "r301_f",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r301_fill(char **pp) {\n"
                + "  char src[32];\n"
                + "  memcpy(*pp, src, 20);\n"
                + "}\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  r301_fill(&p);\n"
                + "}\n"),
                0));

        out.add(cell("c119-r301-flow-sensitive", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern int r301_flag(void);\n"
                + "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  if (r301_flag()) {\n"
                + "    buf[15] = 'x';\n"
                + "  }\n"
                + "}\n"),
                2, null,
                unit("a.c",
                "extern int r301_flag(void);\n"
                + "void r301_f(void) {\n"
                + "  char buf[10];\n"
                + "  if (r301_flag()) {\n"
                + "    buf[5] = 'x';\n"
                + "  }\n"
                + "}\n"),
                0));

        // =====================================================
        // CWE-190: integer overflow
        // =====================================================
        out.add(cell("c190-r301-local", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r301_get(void);\n"
                + "void r301_f(void) {\n"
                + "  int a = r301_get();\n"
                + "  int b = 65535;\n"
                + "  int c = a * b;\n"
                + "}\n"),
                2, null,
                unit("a.c",
                "void r301_f(void) {\n"
                + "  int c = 2 * 3;\n"
                + "}\n"),
                0));

        out.add(cell("c190-r301-cross-proc", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r301_get(void);\n"
                + "int r301_mul(int a, int b) { return a * b; }\n"
                + "void r301_f(void) {\n"
                + "  int c = r301_mul(r301_get(), 65535);\n"
                + "}\n"),
                1, "r301_mul",
                unit("a.c",
                "extern int r301_get(void);\n"
                + "int r301_mul(int a, int b) { return a + b; }\n"
                + "void r301_f(void) {\n"
                + "  int c = r301_mul(r301_get(), 65535);\n"
                + "}\n"),
                0));

        out.add(cell("c190-r301-cross-file", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r301_get(void);\n"
                + "extern int r301_mul(int a, int b);\n"
                + "void r301_f(void) {\n"
                + "  int c = r301_mul(r301_get(), 65535);\n"
                + "}\n",
                "b.c",
                "int r301_mul(int a, int b) { return a * b; }\n"),
                1, "r301_mul",
                unit("a.c",
                "extern int r301_get(void);\n"
                + "extern int r301_mul(int a, int b);\n"
                + "void r301_f(void) {\n"
                + "  int c = r301_mul(r301_get(), 65535);\n"
                + "}\n",
                "b.c",
                "int r301_mul(int a, int b) { return a + b; }\n"),
                0));

        out.add(cell("c190-r301-domain", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r301_get(void);\n"
                + "int r301_mul(int a, int b) { return a * b; }\n"
                + "void r301_small(void) { r301_mul(r301_get(), 65535); }\n"
                + "void r301_big(void) { r301_mul(r301_get(), 2); }\n"),
                1, "r301_mul",
                unit("a.c",
                "extern int r301_get(void);\n"
                + "int r301_mul(int a, int b) { return a + b; }\n"
                + "void r301_small(void) { r301_mul(r301_get(), 65535); }\n"
                + "void r301_big(void) { r301_mul(r301_get(), 2); }\n"),
                0));

        out.add(cell("c190-r301-flow-sensitive", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r301_get(void);\n"
                + "extern int r301_flag(void);\n"
                + "void r301_f(void) {\n"
                + "  int a = r301_get();\n"
                + "  int b = 65535;\n"
                + "  if (r301_flag()) { int c = a * b; }\n"
                + "}\n"),
                2, null,
                unit("a.c",
                "extern int r301_flag(void);\n"
                + "void r301_f(void) {\n"
                + "  if (r301_flag()) { int c = 2 * 3; }\n"
                + "}\n"),
                0));

        // =====================================================
        // CWE-191: integer underflow / wrap-around
        // =====================================================
        // Unsigned wrap-around is well defined in C, and the engine
        // stays silent on it on purpose (R394): the Juliet
        // unsigned_int_min_* families use exactly this shape to ask
        // that it is NOT reported.  The case pins that silence, so the
        // day somebody "fixes" it the suite says so.
        out.add(cell("c191-r301-unsigned-wrap", "CWE-191", IntegerOverflowChecker.class,
                unit("a.c",
                "extern unsigned int r301_get(void);\n"
                + "void r301_f(void) {\n"
                + "  unsigned int a = r301_get();\n"
                + "  unsigned int b = 10;\n"
                + "  unsigned int c = a - b;\n"
                + "}\n"),
                0, null,
                unit("a.c",
                "extern unsigned int r301_get(void);\n"
                + "void r301_f(void) {\n"
                + "  unsigned int a = r301_get();\n"
                + "  unsigned int b = 10;\n"
                + "  unsigned int c = a + b;\n"
                + "}\n"),
                0));

        out.add(cell("c191-r301-unsigned-wrap-cross-proc", "CWE-191",
                IntegerOverflowChecker.class,
                unit("a.c",
                "extern unsigned int r301_get(void);\n"
                + "unsigned int r301_sub(unsigned int a, unsigned int b) { return a - b; }\n"
                + "void r301_f(void) {\n"
                + "  unsigned int c = r301_sub(r301_get(), 10);\n"
                + "}\n"),
                0, null,
                unit("a.c",
                "extern unsigned int r301_get(void);\n"
                + "unsigned int r301_sub(unsigned int a, unsigned int b) { return a + b; }\n"
                + "void r301_f(void) {\n"
                + "  unsigned int c = r301_sub(r301_get(), 10);\n"
                + "}\n"),
                0));

        // A SIGNED multiplication can leave the range of the type, and
        // that one is a defect.
        out.add(cell("c191-r301-signed-mul", "CWE-191", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r301_get(void);\n"
                + "void r301_f(void) {\n"
                + "  int a = r301_get();\n"
                + "  int b = 65535;\n"
                + "  int c = a * b;\n"
                + "}\n"),
                2, null,
                unit("a.c",
                "void r301_f(void) {\n"
                + "  int c = 2 * 3;\n"
                + "}\n"),
                0));

        // =====================================================
        // CWE-476: null pointer dereference
        // =====================================================
        out.add(cell("c476-r301-local", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r301_f(void) {\n"
                + "  char *p = 0;\n"
                + "  *p = 'x';\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "void r301_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  *p = 'x';\n"
                + "}\n"),
                0));
        // R328: the defect is reported ONCE, by the caller - it owns
        // the fact (the pointer is null because of what the caller
        // did).  Before this round the caller and the callee each
        // reported it, and the count was pinned at 2.

        out.add(cell("c476-r301-cross-proc", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r301_touch(char *p) { *p = 'x'; }\n"
                + "void r301_f(void) {\n"
                + "  char *p = 0;\n"
                + "  r301_touch(p);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "void r301_touch(char *p) { *p = 'x'; }\n"
                + "void r301_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  r301_touch(p);\n"
                + "}\n"),
                0));
        // R328: the defect is reported ONCE, by the caller - it owns
        // the fact (the pointer is null because of what the caller
        // did).  Before this round the caller and the callee each
        // reported it, and the count was pinned at 2.

        out.add(cell("c476-r301-cross-file", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern void r301_touch(char *p);\n"
                + "void r301_f(void) {\n"
                + "  char *p = 0;\n"
                + "  r301_touch(p);\n"
                + "}\n",
                "b.c",
                "void r301_touch(char *p) { *p = 'x'; }\n"),
                1, null,
                unit("a.c",
                "extern void r301_touch(char *p);\n"
                + "void r301_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  r301_touch(p);\n"
                + "}\n",
                "b.c",
                "void r301_touch(char *p) { *p = 'x'; }\n"),
                0));

        // Domain sensitivity: one caller hands over a null pointer, the
        // other a valid one.  The finding belongs to the first.
        // R328: the defect is reported ONCE, by the caller - it owns
        // the fact (the pointer is null because of what the caller
        // did).  Before this round the caller and the callee each
        // reported it, and the count was pinned at 2.
        out.add(cell("c476-r301-domain", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r301_touch(char *p) { *p = 'x'; }\n"
                + "void r301_bad(void) {\n"
                + "  char *p = 0;\n"
                + "  r301_touch(p);\n"
                + "}\n"
                + "void r301_good(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  r301_touch(p);\n"
                + "}\n"),
                1, "r301_bad",
                unit("a.c",
                "void r301_touch(char *p) { *p = 'x'; }\n"
                + "void r301_good(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  r301_touch(p);\n"
                + "}\n"),
                0));

        out.add(cell("c476-r301-flow-sensitive", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern int r301_flag(void);\n"
                + "void r301_f(void) {\n"
                + "  char *p = 0;\n"
                + "  if (r301_flag()) { *p = 'x'; }\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern int r301_flag(void);\n"
                + "void r301_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  if (r301_flag()) { *p = 'x'; }\n"
                + "}\n"),
                0));

        // =====================================================
        // CWE-415: double free
        // =====================================================
        out.add(cell("c415-r301-local", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "  free(p);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "}\n"),
                0));

        out.add(cell("c415-r301-cross-proc", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r301_release(void *p) { free(p); }\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r301_release(p);\n"
                + "  r301_release(p);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r301_release(void *p) { free(p); }\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r301_release(p);\n"
                + "}\n"),
                0));

        out.add(cell("c415-r301-cross-file", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r301_release(void *p);\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r301_release(p);\n"
                + "  r301_release(p);\n"
                + "}\n",
                "b.c",
                "extern void free(void *p);\n"
                + "void r301_release(void *p) { free(p); }\n"),
                1, null,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r301_release(void *p);\n"
                + "void r301_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r301_release(p);\n"
                + "}\n",
                "b.c",
                "extern void free(void *p);\n"
                + "void r301_release(void *p) { free(p); }\n"),
                0));

        // Domain sensitivity: one caller frees twice, the other once.
        out.add(cell("c415-r301-domain", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r301_release(void *p) { free(p); }\n"
                + "void r301_bad(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r301_release(p);\n"
                + "  r301_release(p);\n"
                + "}\n"
                + "void r301_good(void) {\n"
                + "  char *q = (char *)malloc(10);\n"
                + "  r301_release(q);\n"
                + "}\n"),
                1, "r301_bad",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r301_release(void *p) { free(p); }\n"
                + "void r301_good(void) {\n"
                + "  char *q = (char *)malloc(10);\n"
                + "  r301_release(q);\n"
                + "}\n"),
                0));

        // =====================================================
        // CWE-78: taint
        // =====================================================
        out.add(cell("c78-r301-flow-sensitive", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int r301_flag(void);\n"
                + "extern int system(const char *cmd);\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  if (r301_flag()) { recv(0, buf, 64, 0); }\n"
                + "  system(buf);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern int r301_flag(void);\n"
                + "extern int system(const char *cmd);\n"
                + "void r301_f(void) {\n"
                + "  char buf[64] = \"ls\";\n"
                + "  if (r301_flag()) { }\n"
                + "  system(buf);\n"
                + "}\n"),
                0));

        out.add(cell("c78-r301-cross-proc", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r301_read_into(char *buf) { recv(0, buf, 64, 0); }\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  r301_read_into(buf);\n"
                + "  system(buf);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r301_read_into(char *buf) { }\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  r301_read_into(buf);\n"
                + "  system(buf);\n"
                + "}\n"),
                0));

        out.add(cell("c78-r301-domain", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r301_bad(void) {\n"
                + "  char buf[64];\n"
                + "  recv(0, buf, 64, 0);\n"
                + "  system(buf);\n"
                + "}\n"
                + "void r301_good(void) {\n"
                + "  char buf[64] = \"ls\";\n"
                + "  system(buf);\n"
                + "}\n"),
                1, "r301_bad",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r301_good(void) {\n"
                + "  char buf[64] = \"ls\";\n"
                + "  system(buf);\n"
                + "}\n"),
                0));

        out.add(cell("c78-r301-points-to", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  recv(0, p, 64, 0);\n"
                + "  system(p);\n"
                + "}\n"),
                1, null,
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r301_f(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  system(p);\n"
                + "}\n"),
                0));

        return out;
    }

    /** The cases of the matrix. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount());
            if (c.reportFunction() != null) report.function(c.reportFunction());
            for (String[] f : filesOf(c.reportFiles())) report.file(f[0], f[1]);
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            for (String[] f : filesOf(c.quietFiles())) quiet.file(f[0], f[1]);
            out.add(quiet.build());
        }
        return out;
    }

    /** One cell of the matrix. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                              String[] reportFiles, int reportCount, String reportFunction,
                              String[] quietFiles, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportCount, reportFunction,
                quietFiles, quietCount);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
     *
     * <p>The flat shape keeps the call sites readable - a case with two
     * translation units is one call with four arguments, not two calls
     * with a helper in between.</p>
     */
    private static String[] unit(String... parts) {
        return parts;
    }

    /** Splits the flat list into the name/source pairs the builder takes. */
    private static String[][] filesOf(String[] flat) {
        String[][] out = new String[flat.length / 2][];
        for (int i = 0; i < out.length; i++) {
            out[i] = new String[] {flat[2 * i], flat[2 * i + 1]};
        }
        return out;
    }
}
