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
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;

/**
 * R329: the capability matrix, sixteenth edition - the null CHECK the
 * checker did not see.
 *
 * <p>C spells the null pointer three ways, and the TAC keeps all three:</p>
 *
 * <ul>
 *   <li>{@code p == 0} - the constant zero;</li>
 *   <li>{@code p == NULL} - the {@code NULL} macro, which expands to a
 *       CAST of zero, and the TAC keeps the cast - so the operand is a
 *       <b>variable</b>;</li>
 *   <li>{@code p == null} - a name the program never defines.</li>
 * </ul>
 *
 * <p>The narrow null-pointer checker had a private reader that knew only
 * the first spelling, so {@code p == NULL} - the spelling every Juliet
 * file uses - was not a check at all.  A program that HAS the check was
 * reported as a null dereference, and the Juliet CWE-476 and CWE-467
 * families reported their GOOD sides.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r329-null-macro-guard} - the check spelled as the
 *       macro;</li>
 *   <li>{@code c476-r329-bitwise-and} - the bitwise {@code &} does not
 *       short-circuit, so the check does not cover the dereference, and
 *       the logical {@code &&} does;</li>
 *   <li>{@code c476-r329-null-macro-swapped} - the comparison written
 *       the other way round, and the check that belongs to ANOTHER
 *       variable;</li>
 *   <li>{@code c476-r329-null-zero-spelling} - the spelling the reader
 *       already knew, which must not change.</li>
 * </ul>
 */
public final class R329MatrixCases {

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

    private R329MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void exit(int code);\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The check spelled as the macro.  The report half has no check
        // at all; the quiet half has one - and the reader that knew only
        // the constant spelling could not see it.
        out.add(cell("c476-r329-null-macro-guard", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = NULL;\n"
                + "  char c = *p;\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  char c = *p;\n"
                + "}\n"),
                1, 0, null, null));

        // The bitwise AND does not short-circuit, so the check does not
        // cover the dereference; the logical AND does.
        out.add(cell("c476-r329-bitwise-and", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = NULL;\n"
                + "  if ((p != NULL) & (*p == 'x')) { }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = NULL;\n"
                + "  if ((p != NULL) && (*p == 'x')) { }\n"
                + "}\n"),
                1, 0, null, null));

        // The comparison written the other way round - and the check
        // that belongs to ANOTHER variable.  The reader has to name the
        // variable the check is about, not the variable that happens to
        // be on the left.
        out.add(cell("c476-r329-null-macro-swapped", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = NULL;\n"
                + "  char *q = (char *)malloc(20);\n"
                + "  if (NULL == q) { exit(-1); }\n"
                + "  char c = *p;\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (NULL == p) { exit(-1); }\n"
                + "  char c = *p;\n"
                + "}\n"),
                1, 0, null, null));

        // The spelling the reader already knew: the constant zero.  It
        // must not change - and the check must not silence a
        // dereference it does not cover.
        out.add(cell("c476-r329-null-zero-spelling", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = NULL;\n"
                + "  char c = *p;\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == 0) { exit(-1); }\n"
                + "  char c = *p;\n"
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
                             String[] reportFiles, String reportFunction, String[] quietFiles,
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
