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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R316: the capability matrix, third edition.
 *
 * <p>The second edition (R313) asked the dimensions that a program's
 * <em>shape</em> decides: does the fact cross a file boundary, does it
 * depend on the call context, does it depend on which object a name
 * points at.  The third edition asks the dimensions that a program's
 * <em>route</em> decides - the route a value takes from the place it
 * is written to the place it is released, and the route the two
 * releases of one object take through the program.</p>
 *
 * <p>Two of the cells are new ground, and one of them is a gap:</p>
 *
 * <ul>
 *   <li>the two releases of one object need not have a common caller -
 *       the program may reach them through two chains that meet
 *       further up, and the place where they meet decides which of
 *       the two is the second one.  Before R316 the order of such a
 *       pair was undecided and the finding landed on whichever of the
 *       two the tie-break picked, which is the alphabetical order of
 *       their names and not the order of the program;</li>
 *   <li>the two releases need not be in branches that both run - and
 *       at that distance the engine used to report a double free that
 *       the program cannot make;</li>
 *   <li>a release of a value that sits <em>inside</em> the object a
 *       parameter points at - {@code free(p->field)}, {@code
 *       free(p[i])} - is not seen at all.  The cell is written down as
 *       a known gap, with the number the engine produces today, so
 *       the day it starts reporting, the suite says so.</li>
 * </ul>
 *
 * <p>Every cell is a pair: the shape that has to produce a finding, and
 * the shape next to it that must not.  The second half is the half that
 * matters, because a checker that fires on everything passes the first
 * half.</p>
 */
public final class R316MatrixCases {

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

    private R316MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-415: the order of two releases whose functions have
        // no common caller
        // =====================================================

        // The two release functions are reached through two chains
        // that meet in the driver: the driver calls the first helper,
        // which calls the first release function, and then the second
        // helper, which calls the second one.
        //
        // The names are chosen so that the alphabetical order and the
        // order of the program disagree: the function that runs first
        // sorts last.  A finding that lands on the alphabetically later
        // function is the tie-break of the checker, not the order of
        // the program.
        out.add(cell("c415-r316-multi-level-order", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_mid_left(void);\n"
                + "extern void r316_mid_right(void);\n"
                + "void r316_driver(void) {\n"
                + "  r316_mid_left();\n"
                + "  r316_mid_right();\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_zzz_runs_first(void);\n"
                + "void r316_mid_left(void) {\n"
                + "  r316_zzz_runs_first();\n"
                + "}\n"
                + "void r316_zzz_runs_first(void) {\n"
                + "  free(r316_block);\n"
                + "}\n",
                "c.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_aaa_runs_second(void);\n"
                + "void r316_mid_right(void) {\n"
                + "  r316_aaa_runs_second();\n"
                + "}\n"
                + "void r316_aaa_runs_second(void) {\n"
                + "  free(r316_block);\n"
                + "}\n"),
                "r316_aaa_runs_second",
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_mid_left(void);\n"
                + "void r316_driver(void) {\n"
                + "  r316_mid_left();\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_zzz_runs_first(void);\n"
                + "void r316_mid_left(void) {\n"
                + "  r316_zzz_runs_first();\n"
                + "}\n"
                + "void r316_zzz_runs_first(void) {\n"
                + "  free(r316_block);\n"
                + "}\n"),
                1, 0, null, null));

        // The same two chains, but the driver puts them in the two arms
        // of a branch: only one of them ever runs, so the two releases
        // can never both happen and there is no double free.
        out.add(cell("c415-r316-multi-level-exclusive", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_mid_left(void);\n"
                + "extern void r316_mid_right(void);\n"
                + "void r316_driver(void) {\n"
                + "  r316_mid_left();\n"
                + "  r316_mid_right();\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_zzz_runs_first(void);\n"
                + "void r316_mid_left(void) {\n"
                + "  r316_zzz_runs_first();\n"
                + "}\n"
                + "void r316_zzz_runs_first(void) {\n"
                + "  free(r316_block);\n"
                + "}\n",
                "c.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_aaa_runs_second(void);\n"
                + "void r316_mid_right(void) {\n"
                + "  r316_aaa_runs_second();\n"
                + "}\n"
                + "void r316_aaa_runs_second(void) {\n"
                + "  free(r316_block);\n"
                + "}\n"),
                "r316_aaa_runs_second",
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern int r316_flag(void);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_mid_left(void);\n"
                + "extern void r316_mid_right(void);\n"
                + "void r316_driver(void) {\n"
                + "  if (r316_flag()) {\n"
                + "    r316_mid_left();\n"
                + "  } else {\n"
                + "    r316_mid_right();\n"
                + "  }\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_zzz_runs_first(void);\n"
                + "void r316_mid_left(void) {\n"
                + "  r316_zzz_runs_first();\n"
                + "}\n"
                + "void r316_zzz_runs_first(void) {\n"
                + "  free(r316_block);\n"
                + "}\n",
                "c.c",
                "extern void free(void *pointer);\n"
                + "extern void *r316_block;\n"
                + "extern void r316_aaa_runs_second(void);\n"
                + "void r316_mid_right(void) {\n"
                + "  r316_aaa_runs_second();\n"
                + "}\n"
                + "void r316_aaa_runs_second(void) {\n"
                + "  free(r316_block);\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-415: a release of a value that sits inside the object
        // a parameter points at
        // =====================================================

        // The callee releases the member of the object it was handed,
        // and the caller releases the same member itself: the same
        // block is given back twice.
        //
        // R317: this was a gap - the release of the member is named by
        // a temporary the front end read the member into, and the name
        // of that temporary says nothing about the place.  The release
        // carries the place now, and the two sides of the call name
        // the same one.
        out.add(cell("c415-r316-member-release", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "struct r316_box { void *slot; void *other; };\n"
                + "extern void r316_release_box(struct r316_box *box);\n"
                + "void r316_df_member(void) {\n"
                + "  struct r316_box box;\n"
                + "  box.slot = malloc(64);\n"
                + "  r316_release_box(&box);\n"
                + "  free(box.slot);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "struct r316_box { void *slot; void *other; };\n"
                + "void r316_release_box(struct r316_box *box) {\n"
                + "  free(box->slot);\n"
                + "}\n"),
                "r316_df_member",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "struct r316_box { void *slot; void *other; };\n"
                + "extern void r316_release_box(struct r316_box *box);\n"
                + "void r316_df_member_two(void) {\n"
                + "  struct r316_box box;\n"
                + "  box.slot = malloc(64);\n"
                + "  box.other = malloc(64);\n"
                + "  r316_release_box(&box);\n"
                + "  free(box.other);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "struct r316_box { void *slot; void *other; };\n"
                + "void r316_release_box(struct r316_box *box) {\n"
                + "  free(box->slot);\n"
                + "}\n"),
                1, 0, null, null));

        // The same, with an element of an array instead of a member.
        //
        // R317: this was a gap too, and it closed with the same change:
        // the caller has an array and says "element 0", the callee has
        // a pointer to that array and says "element 0" as well.
        out.add(cell("c415-r316-element-release", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r316_release_slots(void **slots);\n"
                + "void r316_df_element(void) {\n"
                + "  void *slots[2];\n"
                + "  slots[0] = malloc(64);\n"
                + "  r316_release_slots(slots);\n"
                + "  free(slots[0]);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r316_release_slots(void **slots) {\n"
                + "  free(slots[0]);\n"
                + "}\n"),
                "r316_df_element",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r316_release_slots(void **slots);\n"
                + "void r316_df_element_two(void) {\n"
                + "  void *slots[2];\n"
                + "  slots[0] = malloc(64);\n"
                + "  slots[1] = malloc(64);\n"
                + "  r316_release_slots(slots);\n"
                + "  free(slots[1]);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r316_release_slots(void **slots) {\n"
                + "  free(slots[0]);\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-415: the release state is judged per call context
        // =====================================================

        // One helper, two callers: the first one releases the block
        // itself and then hands it to the helper, the second one only
        // hands it over.  The finding belongs to the first caller.
        out.add(cell("c415-r316-domain-release-state", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r316_release(void **holder);\n"
                + "void r316_df_domain_bad(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  free(block);\n"
                + "  r316_release(&block);\n"
                + "}\n"
                + "void r316_df_domain_good(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r316_release(&block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r316_release(void **holder) {\n"
                + "  free(*holder);\n"
                + "}\n"),
                "r316_df_domain_bad",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "extern void r316_release(void **holder);\n"
                + "void r316_df_domain_good(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  r316_release(&block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "void r316_release(void **holder) {\n"
                + "  free(*holder);\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-134: the format string crosses a file boundary
        // =====================================================

        // The buffer is filled by a helper of another translation unit,
        // and the format string is the buffer.
        out.add(cell("c134-r316-cross-file", "CWE-134",
                TaintChecker.class,
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int printf(const char *fmt);\n"
                + "extern void r316_fill(char *dst);\n"
                + "void r316_fmt_xfile(void) {\n"
                + "  char buf[64];\n"
                + "  r316_fill(buf);\n"
                + "  printf(buf);\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "void r316_fill(char *dst) {\n"
                + "  recv(0, dst, 64, 0);\n"
                + "}\n"),
                "r316_fmt_xfile",
                unit("a.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "extern int printf(const char *fmt);\n"
                + "extern void r316_fill(char *dst);\n"
                + "void r316_fmt_xfile_ok(void) {\n"
                + "  char buf[64];\n"
                + "  r316_fill(buf);\n"
                + "  printf(\"hello\");\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "void r316_fill(char *dst) {\n"
                + "  recv(0, dst, 64, 0);\n"
                + "}\n"),
                1, 0, null, null));

        // The same, with the buffer at file scope.
        out.add(cell("c134-r316-cross-file-global", "CWE-134",
                TaintChecker.class,
                unit("a.c",
                "extern char r316_buf[64];\n"
                + "extern int printf(const char *fmt);\n"
                + "void r316_fmt_global(void) {\n"
                + "  printf(r316_buf);\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "char r316_buf[64];\n"
                + "void r316_fill_global(void) {\n"
                + "  recv(0, r316_buf, 64, 0);\n"
                + "}\n"),
                "r316_fmt_global",
                unit("a.c",
                "extern char r316_buf[64];\n"
                + "extern int printf(const char *fmt);\n"
                + "void r316_fmt_global_ok(void) {\n"
                + "  printf(\"hello\");\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "char r316_buf[64];\n"
                + "void r316_fill_global(void) {\n"
                + "  recv(0, r316_buf, 64, 0);\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-36: the path crosses a file boundary
        // =====================================================

        // The path is filled by a helper of another translation unit.
        out.add(cell("c36-r316-cross-file", "CWE-36",
                TaintChecker.class,
                unit("a.c",
                "extern void r316_read_path(char *dst);\n"
                + "extern void *fopen(const char *path, const char *mode);\n"
                + "void r316_path_xfile(void) {\n"
                + "  char path[64];\n"
                + "  r316_read_path(path);\n"
                + "  fopen(path, \"r\");\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "void r316_read_path(char *dst) {\n"
                + "  recv(0, dst, 64, 0);\n"
                + "}\n"),
                "r316_path_xfile",
                unit("a.c",
                "extern void r316_read_path(char *dst);\n"
                + "extern void *fopen(const char *path, const char *mode);\n"
                + "void r316_path_xfile_ok(void) {\n"
                + "  char path[64];\n"
                + "  r316_read_path(path);\n"
                + "  fopen(\"/tmp/fixed\", \"r\");\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "void r316_read_path(char *dst) {\n"
                + "  recv(0, dst, 64, 0);\n"
                + "}\n"),
                1, 0, null, null));

        // The same, with the path at file scope.
        out.add(cell("c36-r316-cross-file-global", "CWE-36",
                TaintChecker.class,
                unit("a.c",
                "extern char r316_path[64];\n"
                + "extern void *fopen(const char *path, const char *mode);\n"
                + "void r316_path_global(void) {\n"
                + "  fopen(r316_path, \"r\");\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "char r316_path[64];\n"
                + "void r316_fill_path(void) {\n"
                + "  recv(0, r316_path, 64, 0);\n"
                + "}\n"),
                "r316_path_global",
                unit("a.c",
                "extern char r316_path[64];\n"
                + "extern void *fopen(const char *path, const char *mode);\n"
                + "void r316_path_global_ok(void) {\n"
                + "  fopen(\"/tmp/fixed\", \"r\");\n"
                + "}\n",
                "b.c",
                "extern int recv(int s, void *b, unsigned long n, int f);\n"
                + "char r316_path[64];\n"
                + "void r316_fill_path(void) {\n"
                + "  recv(0, r316_path, 64, 0);\n"
                + "}\n"),
                1, 0, null, null));

        return out;
    }

    /** The measured cases of the round. */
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
