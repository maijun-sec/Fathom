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
 * R317: the capability matrix, fourth edition - the place a release
 * gives back.
 *
 * <p>R316 wrote down two cells as known gaps: a release of a value
 * that sits <em>inside</em> an object - a member, an element - was
 * not seen at all.  R317 gives the release a place - the object and the
 * path inside it - and the two cells are green.</p>
 *
 * <p>This edition pins the two shapes around that change, because a
 * place is only a place as long as the two sides of a call name it the
 * same way:</p>
 *
 * <ul>
 *   <li>the member handed over <b>by value</b>: the callee gets a copy
 *       of the aggregate, and the member of the copy holds the same
 *       pointer as the member of the caller's aggregate - so the block
 *       is given back twice;</li>
 *   <li>the member <b>refilled</b> between the two releases: the callee
 *       gave back the first block, the caller gives back the second
 *       one, and the two are not the same block.</li>
 * </ul>
 *
 * <p>Every cell is a pair: the shape that has to produce a finding, and
 * the shape next to it that must not.</p>
 */
public final class R317MatrixCases {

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

    private R317MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // =====================================================
        // CWE-415: the member of a copy of the aggregate
        // =====================================================

        // The aggregate is handed over by value, so the callee works on
        // a copy of it - and the member of the copy holds the same
        // pointer as the member of the caller's aggregate.  The block
        // is given back twice.
        out.add(cell("c415-r317-member-by-value", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "extern void r317_release_box(struct r317_box box);\n"
                + "void r317_df_member_value(void) {\n"
                + "  struct r317_box box;\n"
                + "  box.slot = malloc(64);\n"
                + "  r317_release_box(box);\n"
                + "  free(box.slot);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "void r317_release_box(struct r317_box box) {\n"
                + "  free(box.slot);\n"
                + "}\n"),
                "r317_df_member_value",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "extern void r317_release_box(struct r317_box box);\n"
                + "void r317_df_member_value_two(void) {\n"
                + "  struct r317_box box;\n"
                + "  box.slot = malloc(64);\n"
                + "  box.other = malloc(64);\n"
                + "  r317_release_box(box);\n"
                + "  free(box.other);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "void r317_release_box(struct r317_box box) {\n"
                + "  free(box.slot);\n"
                + "}\n"),
                1, 0, null, null));

        // =====================================================
        // CWE-415: the place was refilled between the two releases
        // =====================================================

        // The member holds a block, the callee gives it back, and the
        // caller fills the member with another block before it gives
        // that one back.  Two different blocks, two releases, no double
        // free.
        out.add(cell("c415-r317-place-rewritten", "CWE-415",
                DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "extern void r317_release_box(struct r317_box *box);\n"
                + "void r317_df_refilled(void) {\n"
                + "  struct r317_box box;\n"
                + "  box.slot = malloc(64);\n"
                + "  r317_release_box(&box);\n"
                + "  free(box.slot);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "void r317_release_box(struct r317_box *box) {\n"
                + "  free(box->slot);\n"
                + "}\n"),
                "r317_df_refilled",
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "extern void r317_release_box(struct r317_box *box);\n"
                + "void r317_df_refilled_twice(void) {\n"
                + "  struct r317_box box;\n"
                + "  box.slot = malloc(64);\n"
                + "  r317_release_box(&box);\n"
                + "  box.slot = malloc(64);\n"
                + "  free(box.slot);\n"
                + "}\n",
                "b.c",
                "extern void free(void *pointer);\n"
                + "struct r317_box { void *slot; void *other; };\n"
                + "void r317_release_box(struct r317_box *box) {\n"
                + "  free(box->slot);\n"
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
