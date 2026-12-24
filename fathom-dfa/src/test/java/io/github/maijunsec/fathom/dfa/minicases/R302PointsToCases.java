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
 * R302: the points-to column of the capability matrix.
 *
 * <p>R301 wrote the matrix down; this round fills in the column that was
 * thin. The null pointer class is the one the column matters most for,
 * because "is this pointer null" is a question about the <em>object</em>
 * rather than about the name - and the first six cells are the shapes a
 * null travels through:</p>
 *
 * <ul>
 *   <li>a <b>copy</b> - {@code char *q = p;} - the null moves to another
 *       name;</li>
 *   <li>a <b>pointer to pointer</b> - the null is read back out of the
 *       address of the pointer;</li>
 *   <li>a <b>member</b> - the null sits in a struct field;</li>
 *   <li>an <b>array element</b> - the null sits in an array;</li>
 *   <li><b>two callers</b> - one hands over a null, the other a valid
 *       pointer, and the finding has to land on the wrong one only;</li>
 *   <li><b>two files</b> - the helper that dereferences lives in another
 *       translation unit.</li>
 * </ul>
 *
 * <p>The last five cells keep the column from being one row deep: the
 * buffer overflow, the integer overflow, the taint and the double free
 * each travel through a pointer as well.</p>
 *
 * <p>Every cell has a reporting shape and a quiet shape, and both are
 * pinned. The quiet shape is the one that matters - a checker that fires
 * on everything passes every reporting shape and is wrong about the whole
 * column. The two double-free cells were the exception: the engine was
 * silent on them, so they were pinned as <em>known gaps</em>; R303 gave
 * the allocation side a notion of "the same object under two names", and
 * they are ordinary reporting cells now.</p>
 */
public final class R302PointsToCases {

    /**
     * The shape of one cell: the reporting snippet and the quiet one.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that judges the snippet
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on, or null
     * @param reportVerdict  how the reporting shape relates to the rule
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, int reportCount, String reportFunction,
                        MiniCase.Verdict reportVerdict,
                        String[] quietFiles, int quietCount) { }

    private R302PointsToCases() { }

    /** The cells of the column. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-476: the null lives in a place
        // =====================================================
        out.add(cell("c476-r302-pt-copy", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r302_f(void) {\n"
                + "  char *p = 0;\n"
                + "  char *q = p;\n"
                + "  *q = 'x';\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "void r302_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  char *q = p;\n"
                + "  *q = 'x';\n"
                + "}\n"),
                0));

        // The null is read back out of the address of the pointer: the
        // slot behind the pointer-to-pointer holds it, not a name.
        out.add(cell("c476-r302-pt-deref", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r302_f(void) {\n"
                + "  char *p = 0;\n"
                + "  char **pp = &p;\n"
                + "  char *q = *pp;\n"
                + "  *q = 'x';\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "void r302_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  char **pp = &p;\n"
                + "  char *q = *pp;\n"
                + "  *q = 'x';\n"
                + "}\n"),
                0));

        // The null sits in a struct member.
        out.add(cell("c476-r302-pt-member", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "struct r302_s { char *p; };\n"
                + "void r302_f(void) {\n"
                + "  struct r302_s s;\n"
                + "  s.p = 0;\n"
                + "  *s.p = 'x';\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "struct r302_s { char *p; };\n"
                + "void r302_f(void) {\n"
                + "  char buf[4];\n"
                + "  struct r302_s s;\n"
                + "  s.p = buf;\n"
                + "  *s.p = 'x';\n"
                + "}\n"),
                0));

        // The null sits in an array element.
        out.add(cell("c476-r302-pt-element", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r302_f(void) {\n"
                + "  char *a[2];\n"
                + "  a[0] = 0;\n"
                + "  *a[0] = 'x';\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "void r302_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *a[2];\n"
                + "  a[0] = buf;\n"
                + "  *a[0] = 'x';\n"
                + "}\n"),
                0));

        // Two callers of one helper: one hands over a null, the other a
        // valid pointer. The finding has to land on the bad one, and the
        // good one has to stay silent - the two callers' locals share
        // their names, so a name-keyed null set cannot tell them apart.
        // R328: the defect is reported ONCE, by the caller - it owns
        // the fact (the pointer is null because of what the caller
        // did).  Before this round the caller and the callee each
        // reported it, and the count was pinned at 2.
        out.add(cell("c476-r302-pt-domain", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r302_touch(char *p) { *p = 'x'; }\n"
                + "void r302_bad(void) {\n"
                + "  char *p = 0;\n"
                + "  char *q = p;\n"
                + "  r302_touch(q);\n"
                + "}\n"
                + "void r302_good(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  char *q = p;\n"
                + "  r302_touch(q);\n"
                + "}\n"),
                1, "r302_bad", MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "void r302_touch(char *p) { *p = 'x'; }\n"
                + "void r302_good(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  char *q = p;\n"
                + "  r302_touch(q);\n"
                + "}\n"),
                0));

        // The helper that dereferences lives in another translation unit.
        // R328: the defect is reported ONCE, by the caller - it owns
        // the fact (the pointer is null because of what the caller
        // did).  Before this round the caller and the callee each
        // reported it, and the count was pinned at 2.
        out.add(cell("c476-r302-pt-cross-file", "CWE-476", NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern void r302_touch(char *p);\n"
                + "void r302_f(void) {\n"
                + "  char *p = 0;\n"
                + "  char *q = p;\n"
                + "  r302_touch(q);\n"
                + "}\n",
                "b.c",
                "void r302_touch(char *p) { *p = 'x'; }\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void r302_touch(char *p);\n"
                + "void r302_f(void) {\n"
                + "  char buf[4];\n"
                + "  char *p = buf;\n"
                + "  r302_touch(p);\n"
                + "}\n",
                "b.c",
                "void r302_touch(char *p) { *p = 'x'; }\n"),
                0));

        // =====================================================
        // The other classes: the same column, so the matrix is not
        // one row deep and four rows shallow.
        // =====================================================

        // The same buffer is freed through a copy of the pointer.
        // R303: the allocation side has a notion of "the same object
        // under two names" now, so this is no longer a gap.
        out.add(cell("c415-r302-pt-copy", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r302_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = p;\n"
                + "  free(q);\n"
                + "  free(p);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r302_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "}\n"),
                0));

        // The helper frees the copy and the caller frees the original.
        // R303: the same object under two names, across a call.
        out.add(cell("c415-r302-pt-cross-proc", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r302_release(void *p) { free(p); }\n"
                + "void r302_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = p;\n"
                + "  r302_release(q);\n"
                + "  r302_release(p);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r302_release(void *p) { free(p); }\n"
                + "void r302_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r302_release(p);\n"
                + "}\n"),
                0));

        // The too-small buffer is handed over through a pointer.
        out.add(cell("c119-r302-pt-cross-proc", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r302_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r302_f(void) {\n"
                + "  char buf[10];\n"
                + "  char *p = buf;\n"
                + "  r302_fill(p);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r302_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r302_f(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  r302_fill(p);\n"
                + "}\n"),
                0));

        // The overflowing value travels through a pointer.
        out.add(cell("c190-r302-pt-cross-proc", "CWE-190", IntegerOverflowChecker.class,
                unit("a.c",
                "extern int r302_get(void);\n"
                + "int r302_mul(int a, int b) { return a * b; }\n"
                + "void r302_f(void) {\n"
                + "  int *p = 0;\n"
                + "  int c = r302_mul(r302_get(), 65535);\n"
                + "  *p = c;\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "int r302_mul(int a, int b) { return a * b; }\n"
                + "void r302_f(void) {\n"
                + "  int *p = 0;\n"
                + "  int c = r302_mul(2, 2);\n"
                + "  *p = c;\n"
                + "}\n"),
                0));

        // The tainted buffer travels through a pointer into a helper.
        out.add(cell("c78-r302-pt-cross-proc", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r302_read_into(char *buf) { recv(0, buf, 64, 0); }\n"
                + "void r302_f(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  r302_read_into(p);\n"
                + "  system(p);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r302_read_into(char *buf) { }\n"
                + "void r302_f(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  r302_read_into(p);\n"
                + "  system(p);\n"
                + "}\n"),
                0));

        return out;
    }

    /** The cases of the column. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .verdict(c.reportVerdict());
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

    /** One cell of the column. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                              String[] reportFiles, int reportCount, String reportFunction,
                              MiniCase.Verdict reportVerdict,
                              String[] quietFiles, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportCount, reportFunction,
                reportVerdict, quietFiles, quietCount);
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
