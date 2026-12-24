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
 * R332: the capability matrix, nineteenth edition - where a check applies.
 *
 * <p>The narrow CWE-476 checker knew a null check but not <b>where</b>
 * the check applies.  It recorded the guard on both branches of the
 * comparison and treated {@code ==} and {@code !=} the same, so a
 * dereference that happened on the NULL side of the check counted as
 * guarded:</p>
 *
 * <pre>
 *   if (p == NULL) { char c = *p; }   // the read is on the NULL side - a bug
 *   if (p != NULL) { char c = *p; }   // the read is on the other side - correct
 * </pre>
 *
 * <p>It also had a second reader for the same shape - one that looked
 * for the check in the <b>same block</b> as the read.  A Branch is the
 * terminator of its block, so such a check always runs <b>after</b> the
 * read and cannot guard it:</p>
 *
 * <pre>
 *   char c = *p;            // the read
 *   if (p == NULL) { ... }  // the check - too late
 * </pre>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r332-null-side} - the read on the NULL side of the
 *       check has to be reported, and the read on the other side must
 *       stay quiet;</li>
 *   <li>{@code c476-r332-constant-left} - the same with the constant
 *       written on the left;</li>
 *   <li>{@code c476-r332-read-before-check} - the read before the check
 *       has to be reported, and the read after it must stay quiet;</li>
 *   <li>{@code c476-r332-other-pointer} - a check about another pointer
 *       does not cover this one, and the check that does cover it
 *       silences the read.</li>
 * </ul>
 */
public final class R332MatrixCases {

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

    private R332MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void exit(int code);\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The read sits on the NULL side of the check - that is the
        // defect.  The quiet half is the same program with the other
        // operator: there the read is on the side where the pointer is
        // not null.
        out.add(cell("c476-r332-null-side", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) {\n"
                + "    char c = *p;\n"
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p != NULL) {\n"
                + "    char c = *p;\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // The same with the constant on the left - the direction of the
        // comparison is the same fact, whichever side the constant is.
        out.add(cell("c476-r332-constant-left", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (NULL == p) {\n"
                + "    char c = *p;\n"
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (NULL != p) {\n"
                + "    char c = *p;\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // The read comes BEFORE the check.  A Branch is the terminator
        // of its block, so the check runs after the read and cannot
        // guard it.  The quiet half is the same program with the two
        // statements the other way round.
        out.add(cell("c476-r332-read-before-check", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  char c = *p;\n"
                + "  if (p == NULL) { exit(-1); }\n"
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

        // The check is about another pointer, so it does not cover the
        // one that is read.  The quiet half reads the pointer the check
        // is about, on the side where it is not null.
        out.add(cell("c476-r332-other-pointer", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  char *q = (char *)malloc(20);\n"
                + "  if (q == NULL) {\n"
                + "    char c = *p;\n"
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *q = (char *)malloc(20);\n"
                + "  if (q != NULL) {\n"
                + "    char c = *q;\n"
                + "  }\n"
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
