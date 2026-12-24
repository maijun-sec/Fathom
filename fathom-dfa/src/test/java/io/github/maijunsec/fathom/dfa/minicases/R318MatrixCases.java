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
import io.github.maijunsec.fathom.dfa.checkers.integer.DivideByZeroChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R318: the capability matrix, fifth edition - three vulnerability
 * classes against the five analysis dimensions.
 *
 * <p>The earlier editions each asked one question of one shape.  This
 * one asks the whole question: for every class the engine has a
 * checker for, does the checker carry the fact across the
 * translation-unit boundary, across the call, per call site, through
 * a pointer, and along a branch?</p>
 *
 * <p>The three classes are the ones a user asks about first:</p>
 *
 * <ul>
 *   <li><b>taint</b> (CWE-78) - data that comes from outside reaches
 *       a command;</li>
 *   <li><b>array out of bounds</b> (CWE-119) - a write past the end
 *       of a buffer;</li>
 *   <li><b>division by zero</b> (CWE-369) - a divisor that may be
 *       zero.</li>
 * </ul>
 *
 * <p>and the five dimensions are the ones the analysis has to
 * carry:</p>
 *
 * <ul>
 *   <li><b>cross-file</b> - the helper lives in another translation
 *       unit;</li>
 *   <li><b>cross-proc</b> - the helper lives in the same unit;</li>
 *   <li><b>domain</b> - two callers of one helper, one of them wrong,
 *       and the finding has to land on the wrong one and nowhere
 *       else;</li>
 *   <li><b>points-to</b> - the value is reached through a pointer;</li>
 *   <li><b>flow-sensitive</b> - the defect sits on one branch, and the
 *       branch is what makes the difference.</li>
 * </ul>
 *
 * <p>Every cell has two halves: the shape that has to produce a
 * finding, and the shape next to it that must not.  A cell whose
 * quiet half is not quiet is a false positive, and a cell whose
 * reporting half is silent is a gap - both are written down as
 * facts, so the summary can count them.</p>
 *
 * <p>The counts are measured, not guessed: {@link #probeCases()} runs
 * the cells with the expectation zeroed, and the numbers in
 * {@link #all()} are what the engine produced.</p>
 */
public final class R318MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on, or
     *                       null when the function does not matter
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     * @param reportVerdict  the verdict of the reporting shape, or null
     *                       to derive it from the count
     * @param quietVerdict   the verdict of the quiet shape, or null to
     *                       derive it from the count
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount,
                        MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) { }

    private R318MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-78: taint
        // =====================================================

        // The taint enters in one translation unit and the sink is in
        // another: the buffer crosses the file boundary and arrives
        // dirty.
        out.add(cell("c78-r318-cross-file", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "extern int system(const char *cmd);\n"
                + "void r318_taint_cf(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "  system(buf);\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "void r318_fill(char *buf) {\n"
                + "  recv(0, buf, 64, 0);\n"
                + "}\n"),
                "r318_taint_cf",
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "extern int system(const char *cmd);\n"
                + "void r318_taint_cf(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "  system(buf);\n"
                + "}\n",
                "b.c",
                "void r318_fill(char *buf) {\n"
                + "  buf[0] = 'a';\n"
                + "}\n"),
                1, 0, null, null));

        // The same shape with the helper in the same unit.
        out.add(cell("c78-r318-cross-proc", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r318_fill(char *buf) {\n"
                + "  recv(0, buf, 64, 0);\n"
                + "}\n"
                + "void r318_taint_cp(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "  system(buf);\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r318_fill(char *buf) {\n"
                + "  buf[0] = 'a';\n"
                + "}\n"
                + "void r318_taint_cp(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "  system(buf);\n"
                + "}\n"),
                1, 0, null, null));

        // Two callers, one dirty and one clean.  The dirty one is the
        // finding and the clean one must stay silent - a checker that
        // fires on both has no domain.
        out.add(cell("c78-r318-domain", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r318_taint_bad(void) {\n"
                + "  char buf[64];\n"
                + "  recv(0, buf, 64, 0);\n"
                + "  system(buf);\n"
                + "}\n"
                + "void r318_taint_good(void) {\n"
                + "  char buf[64] = \"ls\";\n"
                + "  system(buf);\n"
                + "}\n"),
                "r318_taint_bad",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r318_taint_good(void) {\n"
                + "  char buf[64] = \"ls\";\n"
                + "  system(buf);\n"
                + "}\n"),
                1, 0, null, null));

        // The buffer is reached through a pointer.
        out.add(cell("c78-r318-points-to", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "void r318_taint_pt(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  recv(0, p, 64, 0);\n"
                + "  system(p);\n"
                + "}\n"),
                "r318_taint_pt",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r318_taint_pt(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  system(p);\n"
                + "}\n"),
                1, 0, null, null));

        // The dirty branch is the finding; the same branch with a
        // clean buffer is not.
        out.add(cell("c78-r318-flow-sensitive", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int system(const char *cmd);\n"
                + "extern int r318_flag(void);\n"
                + "void r318_taint_fs(void) {\n"
                + "  char buf[64];\n"
                + "  if (r318_flag()) {\n"
                + "    recv(0, buf, 64, 0);\n"
                + "    system(buf);\n"
                + "  }\n"
                + "}\n"),
                "r318_taint_fs",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "extern int r318_flag(void);\n"
                + "void r318_taint_fs(void) {\n"
                + "  char buf[64];\n"
                + "  if (r318_flag()) {\n"
                + "    buf[0] = 'a';\n"
                + "    system(buf);\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-119: array out of bounds
        // =====================================================

        // The helper that overflows lives in another translation unit;
        // the buffer that is too small belongs to the caller, so the
        // finding has to land on the caller.
        out.add(cell("c119-r318-cross-file", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "void r318_oob_cf(void) {\n"
                + "  char buf[10];\n"
                + "  r318_fill(buf);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"),
                "r318_oob_cf",
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "void r318_oob_cf(void) {\n"
                + "  char buf[10];\n"
                + "  r318_fill(buf);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 5);\n"
                + "}\n"),
                1, 0, null, null));

        // The same shape with the helper in the same unit.
        out.add(cell("c119-r318-cross-proc", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r318_oob_cp(void) {\n"
                + "  char buf[10];\n"
                + "  r318_fill(buf);\n"
                + "}\n"),
                "r318_oob_cp",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r318_oob_cp(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "}\n"),
                1, 0, null, null));

        // Two callers, one with a buffer that is too small.  The
        // finding has to land on that one and not on the other.
        out.add(cell("c119-r318-domain", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r318_oob_small(void) {\n"
                + "  char buf[10];\n"
                + "  r318_fill(buf);\n"
                + "}\n"
                + "void r318_oob_big(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "}\n"),
                "r318_oob_small",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"
                + "void r318_oob_small(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "}\n"
                + "void r318_oob_big(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "}\n"),
                1, 0, null, null));

        // The buffer is reached through a pointer, and the helper takes
        // the address of that pointer.
        out.add(cell("c119-r318-points-to", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char **pp) {\n"
                + "  char src[32];\n"
                + "  memcpy(*pp, src, 20);\n"
                + "}\n"
                + "void r318_oob_pt(void) {\n"
                + "  char buf[10];\n"
                + "  char *p = buf;\n"
                + "  r318_fill(&p);\n"
                + "}\n"),
                "r318_oob_pt",
                unit("a.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char **pp) {\n"
                + "  char src[32];\n"
                + "  memcpy(*pp, src, 20);\n"
                + "}\n"
                + "void r318_oob_pt(void) {\n"
                + "  char buf[64];\n"
                + "  char *p = buf;\n"
                + "  r318_fill(&p);\n"
                + "}\n"),
                1, 0, null, null));

        // The write past the end sits on one branch.
        out.add(cell("c119-r318-flow-sensitive", "CWE-119", OutOfBoundsChecker.class,
                unit("a.c",
                "extern int r318_flag(void);\n"
                + "void r318_oob_fs(void) {\n"
                + "  char buf[10];\n"
                + "  if (r318_flag()) {\n"
                + "    buf[15] = 'x';\n"
                + "  }\n"
                + "}\n"),
                "r318_oob_fs",
                unit("a.c",
                "extern int r318_flag(void);\n"
                + "void r318_oob_fs(void) {\n"
                + "  char buf[10];\n"
                + "  if (r318_flag()) {\n"
                + "    buf[5] = 'x';\n"
                + "  }\n"
                + "}\n"),
                2, 0, null, null));

        // =====================================================
        // CWE-369: division by zero
        // =====================================================

        // The division is in another translation unit, and the caller
        // hands over a zero divisor.
        out.add(cell("c369-r318-cross-file", "CWE-369", DivideByZeroChecker.class,
                unit("a.c",
                "extern int r318_div(int d);\n"
                + "void r318_div0_cf(void) {\n"
                + "  int r = r318_div(0);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n",
                "b.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"),
                "r318_div",
                unit("a.c",
                "extern int r318_div(int d);\n"
                + "void r318_div0_cf(void) {\n"
                + "  int r = r318_div(7);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n",
                "b.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"),
                1, 0, null, null));

        // The same shape with the division in the same unit.
        out.add(cell("c369-r318-cross-proc", "CWE-369", DivideByZeroChecker.class,
                unit("a.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"
                + "void r318_div0_cp(void) {\n"
                + "  int r = r318_div(0);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                "r318_div",
                unit("a.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"
                + "void r318_div0_cp(void) {\n"
                + "  int r = r318_div(7);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                1, 0, null, null));

        // Two callers of one divisor helper: one hands over a zero and
        // one hands over a non-zero, and the finding must not appear
        // twice.
        out.add(cell("c369-r318-domain", "CWE-369", DivideByZeroChecker.class,
                unit("a.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"
                + "void r318_div0_bad(void) {\n"
                + "  int r = r318_div(0);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"
                + "void r318_div0_good(void) {\n"
                + "  int r = r318_div(7);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                "r318_div",
                unit("a.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"
                + "void r318_div0_good(void) {\n"
                + "  int r = r318_div(7);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                1, 0, null, null));

        // The divisor sits behind a pointer: the caller hands over the
        // address of a zero.  The callee cannot see the pointee, so the
        // report is the "may be zero" one - and the guarded twin is
        // the shape that must stay silent.
        out.add(cell("c369-r318-points-to", "CWE-369", DivideByZeroChecker.class,
                unit("a.c",
                "int r318_divp(int *d) {\n"
                + "  return 100 / *d;\n"
                + "}\n"
                + "void r318_div0_pt(void) {\n"
                + "  int z = 0;\n"
                + "  int *p = &z;\n"
                + "  int r = r318_divp(p);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                "r318_divp",
                unit("a.c",
                "int r318_divp(int *d) {\n"
                + "  int v = *d;\n"
                + "  if (v != 0) {\n"
                + "    return 100 / v;\n"
                + "  }\n"
                + "  return 0;\n"
                + "}\n"
                + "void r318_div0_pt(void) {\n"
                + "  int z = 0;\n"
                + "  int *p = &z;\n"
                + "  int r = r318_divp(p);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                1, 0, null, null));

        // The branch is what makes the difference: one arm assigns a
        // zero divisor and the other a non-zero one.
        out.add(cell("c369-r318-flow-sensitive", "CWE-369", DivideByZeroChecker.class,
                unit("a.c",
                "extern int r318_flag(void);\n"
                + "void r318_div0_fs(void) {\n"
                + "  int d = 7;\n"
                + "  if (r318_flag()) {\n"
                + "    d = 0;\n"
                + "  }\n"
                + "  int r = 100 / d;\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                "r318_div0_fs",
                unit("a.c",
                "extern int r318_flag(void);\n"
                + "void r318_div0_fs(void) {\n"
                + "  int d = 7;\n"
                + "  if (r318_flag()) {\n"
                + "    d = 3;\n"
                + "  }\n"
                + "  int r = 100 / d;\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"),
                1, 0, null, null));


        // =====================================================
        // CWE-476: null pointer dereference
        // =====================================================

        // The null sits in a file-scope variable of another unit, and
        // the unit that dereferences it is the one that has to be told.
        out.add(cell("c476-r318-cross-file", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char *r318_g_ptr;\n"
                + "void r318_null_cf(void) {\n"
                + "  char c = *r318_g_ptr;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r318_g_ptr = 0;\n"),
                "r318_null_cf",
                unit("a.c",
                "extern char *r318_g_ptr;\n"
                + "void r318_null_cf(void) {\n"
                + "  char c = *r318_g_ptr;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char r318_g_storage;\n"
                + "char *r318_g_ptr = &r318_g_storage;\n"),
                1, 0, null, null));

        // The null comes back from a helper of the same unit.
        out.add(cell("c476-r318-cross-proc", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "char *r318_make_null(void) {\n"
                + "  return 0;\n"
                + "}\n"
                + "void r318_null_cp(void) {\n"
                + "  char *p = r318_make_null();\n"
                + "  char c = *p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                "r318_null_cp",
                unit("a.c",
                "char *r318_make_null(void) {\n"
                + "  char buf[8];\n"
                + "  return buf;\n"
                + "}\n"
                + "void r318_null_cp(void) {\n"
                + "  char *p = r318_make_null();\n"
                + "  char c = *p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                1, 0, null, null));

        // Two callers, one of them dereferences a null.
        out.add(cell("c476-r318-domain", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r318_null_bad(void) {\n"
                + "  char *p = 0;\n"
                + "  char c = *p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"
                + "void r318_null_good(void) {\n"
                + "  char buf[8];\n"
                + "  char *p = buf;\n"
                + "  char c = *p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                "r318_null_bad",
                unit("a.c",
                "void r318_null_good(void) {\n"
                + "  char buf[8];\n"
                + "  char *p = buf;\n"
                + "  char c = *p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                1, 0, null, null));

        // The null is reached through a pointer to a pointer.
        out.add(cell("c476-r318-points-to", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r318_null_pt(void) {\n"
                + "  char *p = 0;\n"
                + "  char **pp = &p;\n"
                + "  char c = **pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                "r318_null_pt",
                unit("a.c",
                "void r318_null_pt(void) {\n"
                + "  char buf[8];\n"
                + "  char *p = buf;\n"
                + "  char **pp = &p;\n"
                + "  char c = **pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                1, 0, null, null));

        // The null is dereferenced on one branch only.
        out.add(cell("c476-r318-flow-sensitive", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern int r318_flag(void);\n"
                + "void r318_null_fs(void) {\n"
                + "  char *p = 0;\n"
                + "  if (r318_flag()) {\n"
                + "    char c = *p;\n"
                + "    if (c == 0) { c = 1; }\n"
                + "  }\n"
                + "}\n"),
                "r318_null_fs",
                unit("a.c",
                "extern int r318_flag(void);\n"
                + "void r318_null_fs(void) {\n"
                + "  char buf[8];\n"
                + "  char *p = buf;\n"
                + "  if (r318_flag()) {\n"
                + "    char c = *p;\n"
                + "    if (c == 0) { c = 1; }\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // The combined dimension: across the file boundary AND per
        // call site
        // =====================================================

        // The taint enters in another unit, and only one of the two
        // callers is dirty.
        out.add(cell("c78-r318-cross-file-domain", "CWE-78", TaintChecker.class,
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "extern int system(const char *cmd);\n"
                + "void r318_taint_xf_bad(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "  system(buf);\n"
                + "}\n"
                + "void r318_taint_xf_good(void) {\n"
                + "  char buf[64] = \"ls\";\n"
                + "  system(buf);\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "void r318_fill(char *buf) {\n"
                + "  recv(0, buf, 64, 0);\n"
                + "}\n"),
                "r318_taint_xf_bad",
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "extern int system(const char *cmd);\n"
                + "void r318_taint_xf_bad(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "  system(buf);\n"
                + "}\n"
                + "void r318_taint_xf_good(void) {\n"
                + "  char buf[64] = \"ls\";\n"
                + "  system(buf);\n"
                + "}\n",
                "b.c",
                "void r318_fill(char *buf) {\n"
                + "  buf[0] = 'a';\n"
                + "}\n"),
                1, 0, null, null));

        // The overflow is in another unit, and only one of the two
        // callers owns a buffer that is too small.
        out.add(cell("c119-r318-cross-file-domain", "CWE-119",
                OutOfBoundsChecker.class,
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "void r318_oob_xf_small(void) {\n"
                + "  char buf[10];\n"
                + "  r318_fill(buf);\n"
                + "}\n"
                + "void r318_oob_xf_big(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 20);\n"
                + "}\n"),
                "r318_oob_xf_small",
                unit("a.c",
                "extern void r318_fill(char *buf);\n"
                + "void r318_oob_xf_small(void) {\n"
                + "  char buf[10];\n"
                + "  r318_fill(buf);\n"
                + "}\n"
                + "void r318_oob_xf_big(void) {\n"
                + "  char buf[64];\n"
                + "  r318_fill(buf);\n"
                + "}\n",
                "b.c",
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void r318_fill(char *buf) {\n"
                + "  char src[32];\n"
                + "  memcpy(buf, src, 5);\n"
                + "}\n"),
                1, 0, null, null));

        // The division is in another unit, and one of the two callers
        // hands over a zero divisor.
        out.add(cell("c369-r318-cross-file-domain", "CWE-369",
                DivideByZeroChecker.class,
                unit("a.c",
                "extern int r318_div(int d);\n"
                + "void r318_div0_xf_one(void) {\n"
                + "  int r = r318_div(0);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"
                + "void r318_div0_xf_two(void) {\n"
                + "  int r = r318_div(7);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n",
                "b.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"),
                "r318_div",
                unit("a.c",
                "extern int r318_div(int d);\n"
                + "void r318_div0_xf_one(void) {\n"
                + "  int r = r318_div(7);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n"
                + "void r318_div0_xf_two(void) {\n"
                + "  int r = r318_div(7);\n"
                + "  if (r < 0) { r = 0; }\n"
                + "}\n",
                "b.c",
                "int r318_div(int d) {\n"
                + "  return 100 / d;\n"
                + "}\n"),
                1, 0, null, null));

        return out;
    }

    /**
     * The cells of the round, with the counts they have to have.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .verdict(c.reportVerdict() == null
                            ? derivedVerdict(c.reportCount(), true) : c.reportVerdict());
            if (c.reportFunction() != null) {
                report.function(c.reportFunction());
            }
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount())
                    .verdict(c.quietVerdict() == null
                            ? derivedVerdict(c.quietCount(), false) : c.quietVerdict());
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * Every cell, with the count it would have to have set to zero.
     *
     * <p>The measurement probe runs these and prints what the engine
     * actually produces, so the numbers in {@link #all()} are measured
     * rather than guessed.</p>
     */
    public static List<MiniCase> probeCases() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * The verdict a count implies when the cell does not say.
     */
    private static MiniCase.Verdict derivedVerdict(int count, boolean reporting) {
        if (reporting) {
            return count == 0 ? MiniCase.Verdict.KNOWN_GAP : MiniCase.Verdict.AS_EXPECTED;
        }
        return count > 0 ? MiniCase.Verdict.KNOWN_FALSE_POSITIVE : MiniCase.Verdict.AS_EXPECTED;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             int reportCount, int quietCount,
                             MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) {
        return new Cell(id, rule, checker, reportFiles, reportFunction, quietFiles,
                reportCount, quietCount, reportVerdict, quietVerdict);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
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
