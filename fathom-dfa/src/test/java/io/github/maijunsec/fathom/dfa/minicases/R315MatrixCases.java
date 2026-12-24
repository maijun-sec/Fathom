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
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;

/**
 * R315: the shapes the cross-TU release order decides.
 *
 * <p>R314 made the release state of a file-scope object program-wide, and
 * that made two releases of one global visible however far apart they
 * sit.  What it could not say is <em>which</em> of the two releases is
 * the second one: the table was filled in the order the analysis
 * happened to visit the functions, and that order is not the program's
 * order.  So the finding could land on the first release of a pair.</p>
 *
 * <p>R315 decides the order and asks the object identity as well: two
 * releases of one global are a double free only when they give back the
 * same object, and a release of an object the function allocated itself
 * is never the second release of a cross-function pair.</p>
 *
 * <p>Every cell is a pair: the shape that has to produce a finding, and
 * the shape next to it that must not.  The second half is the half that
 * matters, because a checker that fires on everything passes the first
 * half.</p>
 */
public final class R315MatrixCases {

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

    private R315MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-415: which of two releases is the second one
        // =====================================================

        // The caller releases the global and then calls a helper that
        // releases it again.  The helper's release happens during the
        // call, so it is the second one - and the finding has to sit
        // on the helper, not on the caller's line.
        out.add(cell("c415-r315-cross-tu-order", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "extern void r315_release(void);\n"
                + "void r315_caller(void) {\n"
                + "  free(r315_block);\n"
                + "  r315_release();\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r315_block;\n"
                + "void r315_release(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"),
                "r315_release",
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "extern void r315_release(void);\n"
                + "void r315_caller(void) {\n"
                + "  free(r315_block);\n"
                + "  r315_release();\n"
                + "}\n",
                "b.c",
                "extern void *r315_block;\n"
                + "void r315_release(void) {\n"
                + "  r315_block = 0;\n"
                + "}\n"),
                1, 0, null, null));

        // The other way round: the helper releases first, and the
        // caller's own release comes after the call.  The finding has
        // to move to the caller.
        out.add(cell("c415-r315-cross-tu-order-reversed", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "extern void r315_release(void);\n"
                + "void r315_caller(void) {\n"
                + "  r315_release();\n"
                + "  free(r315_block);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r315_block;\n"
                + "void r315_release(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"),
                "r315_caller",
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "extern void r315_release(void);\n"
                + "void r315_caller(void) {\n"
                + "  r315_release();\n"
                + "  free(r315_block);\n"
                + "}\n",
                "b.c",
                "extern void *r315_block;\n"
                + "void r315_release(void) {\n"
                + "  r315_block = 0;\n"
                + "}\n"),
                1, 0, null, null));

        // Two functions, one common caller, and the caller's own order
        // decides which release is the second one.
        out.add(cell("c415-r315-common-caller-order", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "extern void r315_left(void);\n"
                + "extern void r315_right(void);\n"
                + "void r315_driver(void) {\n"
                + "  r315_left();\n"
                + "  r315_right();\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r315_block;\n"
                + "void r315_left(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"
                + "void r315_right(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"),
                "r315_right",
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "extern void r315_left(void);\n"
                + "extern void r315_right(void);\n"
                + "void r315_driver(void) {\n"
                + "  r315_left();\n"
                + "  r315_right();\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r315_block;\n"
                + "void r315_left(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"),
                1, 0, null, null));

        // The quiet half of the cell above: the two helpers sit in the
        // two arms of a branch, so only one of them ever runs.
        out.add(cell("c415-r315-exclusive-callers", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern int r315_flag(void);\n"
                + "void *r315_block;\n"
                + "extern void r315_left(void);\n"
                + "extern void r315_right(void);\n"
                + "void r315_driver(void) {\n"
                + "  if (r315_flag()) {\n"
                + "    r315_left();\n"
                + "  } else {\n"
                + "    r315_right();\n"
                + "  }\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r315_block;\n"
                + "void r315_left(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"
                + "void r315_right(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"),
                null,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern int r315_flag(void);\n"
                + "void *r315_block;\n"
                + "extern void r315_left(void);\n"
                + "extern void r315_right(void);\n"
                + "void r315_driver(void) {\n"
                + "  if (r315_flag()) {\n"
                + "    r315_left();\n"
                + "  } else {\n"
                + "    r315_right();\n"
                + "  }\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "extern void *r315_block;\n"
                + "void r315_left(void) {\n"
                + "  free(r315_block);\n"
                + "}\n"),
                0, 0, MiniCase.Verdict.AS_EXPECTED, null));

        // =====================================================
        // CWE-415: two releases of one global, two objects
        // =====================================================

        // One function releases the object the global holds on entry,
        // the other one releases a block it allocated itself: the
        // first is the second release of the pair.
        //
        // The quiet half is the same shape with two blocks: two
        // different objects, and releasing both is not a double free.
        out.add(cell("c415-r315-two-fresh-releases", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void free(void *pointer);\n"
                + "extern void *r315_block;\n"
                + "void r315_release_inherited(void) {\n"
                + "  free(r315_block);\n"
                + "}\n",
                "b.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "void r315_alloc_fresh(void) {\n"
                + "  r315_block = malloc(64);\n"
                + "  free(r315_block);\n"
                + "}\n"),
                "r315_release_inherited",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "void r315_alloc_fresh(void) {\n"
                + "  r315_block = malloc(64);\n"
                + "  free(r315_block);\n"
                + "}\n",
                "b.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "void r315_alloc_fresh2(void) {\n"
                + "  r315_block = malloc(64);\n"
                + "  free(r315_block);\n"
                + "}\n"),
                1, 0, null, null));

        // The quiet half of the cell above: one function releases the
        // global twice, and that IS a double free.
        out.add(cell("c415-r315-fresh-then-inherited", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "void r315_left(void) {\n"
                + "  r315_block = malloc(64);\n"
                + "  free(r315_block);\n"
                + "  free(r315_block);\n"
                + "}\n"),
                "r315_left",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "void r315_left(void) {\n"
                + "  r315_block = malloc(64);\n"
                + "  free(r315_block);\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-415: the release gives back NULL
        // =====================================================

        // The global is released twice: that IS a double free.
        out.add(cell("c415-r315-nulled-between", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "void r315_nulled(void) {\n"
                + "  r315_block = malloc(64);\n"
                + "  free(r315_block);\n"
                + "  free(r315_block);\n"
                + "}\n"),
                "r315_nulled",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void *r315_block;\n"
                + "void r315_nulled(void) {\n"
                + "  r315_block = malloc(64);\n"
                + "  free(r315_block);\n"
                + "  r315_block = 0;\n"
                + "  free(r315_block);\n"
                + "}\n"),
                1, 0, null, null));

        // The same shape with a local variable: the rule is not about
        // file-scope objects, it is about the object the release gives
        // back.
        out.add(cell("c415-r315-local-nulled-between", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void r315_local_nulled(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  free(block);\n"
                + "  free(block);\n"
                + "}\n"),
                "r315_local_nulled",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "void r315_local_nulled(void) {\n"
                + "  void *block = malloc(64);\n"
                + "  free(block);\n"
                + "  block = 0;\n"
                + "  free(block);\n"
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
