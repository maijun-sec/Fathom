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
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R319: the capability matrix, sixth edition - the place a pointer was
 * read out of.
 *
 * <p>The fifth edition found two false positives of the null rule, and
 * both were the same mistake: a pointer that came out of a <em>load</em>
 * was judged maybe-null, even when the place it was read from holds a
 * value that is plainly not null.</p>
 *
 * <p>The engine's own rule for a null dereference is "the pointer is in
 * the null set", and the null set is a statement about the
 * <em>variable</em>.  A pointer that came out of a member, an array cell
 * or the slot behind a pointer to a pointer is a statement about a
 * <em>place</em>, and the place model knew only one direction of that
 * fact: a place holds null.  So the value read out of a place that holds
 * something else was "unknown", and the conservative fallback - "the
 * IR does not show where this pointer came from, so it may be null" -
 * fired on it.</p>
 *
 * <p>R319 gives the place model its second direction: a place holds
 * null, a place holds a value that is not null, or the analysis does
 * not know.  The three cells below are the shapes of that fact, each
 * with the defect and the shape next to it that must not be reported.</p>
 *
 * <ul>
 *   <li>{@code c476-r319-member-load} - a pointer read out of a
 *       member of an aggregate;</li>
 *   <li>{@code c476-r319-element-load} - a pointer read out of a cell
 *       of an array;</li>
 *   <li>{@code c476-r319-slot-load} - a pointer read out of the slot
 *       behind a pointer to a pointer.</li>
 * </ul>
 */
public final class R319MatrixCases {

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

    private R319MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The pointer comes out of a member of an aggregate.  The
        // member holds the null literal in the reporting shape and the
        // address of a local in the quiet one - the two are the same
        // shape, and only the value in the member differs.
        out.add(cell("c476-r319-member-load", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "struct r319_box { char *p; };\n"
                + "void r319_null_member(void) {\n"
                + "  struct r319_box box;\n"
                + "  box.p = 0;\n"
                + "  char c = *box.p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                "r319_null_member",
                unit("a.c",
                "struct r319_box { char *p; };\n"
                + "void r319_null_member(void) {\n"
                + "  struct r319_box box;\n"
                + "  char buf[8];\n"
                + "  box.p = buf;\n"
                + "  char c = *box.p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                1, 0, null, null));

        // The same for a cell of an array.
        out.add(cell("c476-r319-element-load", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r319_null_element(void) {\n"
                + "  char *slots[2];\n"
                + "  slots[0] = 0;\n"
                + "  char c = *slots[0];\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                "r319_null_element",
                unit("a.c",
                "void r319_null_element(void) {\n"
                + "  char buf[8];\n"
                + "  char *slots[2];\n"
                + "  slots[0] = buf;\n"
                + "  char c = *slots[0];\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                1, 0, null, null));

        // And for the slot behind a pointer to a pointer - the shape
        // the fifth edition recorded as a false positive.
        out.add(cell("c476-r319-slot-load", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r319_null_slot(void) {\n"
                + "  char *p = 0;\n"
                + "  char **pp = &p;\n"
                + "  char c = **pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                "r319_null_slot",
                unit("a.c",
                "void r319_null_slot(void) {\n"
                + "  char buf[8];\n"
                + "  char *p = buf;\n"
                + "  char **pp = &p;\n"
                + "  char c = **pp;\n"
                + "  if (c == 0) { c = 1; }\n"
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
