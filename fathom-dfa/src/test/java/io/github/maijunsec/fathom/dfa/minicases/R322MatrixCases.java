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
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R322: the capability matrix, ninth edition - the null that comes back
 * through a function pointer, and the slot behind a pointer to a pointer.
 *
 * <p>The eighth edition covered the values a file-scope pointer can start
 * out with and the null that crosses a call as a literal.  This edition
 * covers the call whose target the IR does not name: a call through a
 * <b>function pointer</b>.</p>
 *
 * <p>Two cells carry the indirect call - one where the pointer is a local,
 * one where it is a file-scope variable that another unit assigns - and the
 * third carries the slot behind a pointer to a pointer.  The first two were
 * silent before this round: the checker read the name of the <em>pointer</em>
 * off the call and compared it with the bodies in the store, so it never
 * found the body that returns the null.</p>
 *
 * <p>The third cell was a debt: the slot's content was not known, so the
 * engine reported the shape on both halves.  R323 paid it - the tenth
 * edition of the matrix asks the same question with the slot's content in
 * the model.</p>
 */
public final class R322MatrixCases {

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

    private R322MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The null comes back through a FUNCTION POINTER: the pointer
        // holds a function that returns null.  The twin holds a function
        // that returns the address of a local - a value that is not null.
        out.add(cell("c476-r322-indirect-null", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "typedef char *(*r322_get_fn)(void);\n"
                + "char *r322_h_null(void) { return 0; }\n"
                + "void r322_s(void) {\n"
                + "  r322_get_fn f = r322_h_null;\n"
                + "  char c = *f();\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                "r322_s",
                unit("a.c",
                "typedef char *(*r322_get_fn)(void);\n"
                + "char *r322_h_real(void) { char b; return &b; }\n"
                + "void r322_s(void) {\n"
                + "  r322_get_fn f = r322_h_real;\n"
                + "  char c = *f();\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"),
                1, 0, null, null));

        // The same, but the pointer is a FILE-SCOPE variable that another
        // unit assigns - the target is only known to the program.
        out.add(cell("c476-r322-indirect-global", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "typedef char *(*r322_get_fn)(void);\n"
                + "extern r322_get_fn r322_g_fp;\n"
                + "void r322_s(void) {\n"
                + "  char c = *r322_g_fp();\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "typedef char *(*r322_get_fn)(void);\n"
                + "char *r322_h_null(void) { return 0; }\n"
                + "r322_get_fn r322_g_fp;\n"
                + "void r322_setup(void) { r322_g_fp = r322_h_null; }\n"),
                "r322_s",
                unit("a.c",
                "typedef char *(*r322_get_fn)(void);\n"
                + "extern r322_get_fn r322_g_fp;\n"
                + "void r322_s(void) {\n"
                + "  char c = *r322_g_fp();\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "typedef char *(*r322_get_fn)(void);\n"
                + "char *r322_h_real(void) { char b; return &b; }\n"
                + "r322_get_fn r322_g_fp;\n"
                + "void r322_setup(void) { r322_g_fp = r322_h_real; }\n"),
                1, 0, null, null));

        // The slot behind a pointer to a pointer.  The reporting half
        // holds a null pointer, the quiet half a real one.  R323 put the
        // content of a file-scope slot into the place model, so the two
        // halves differ now - this cell used to be the matrix's debt.
        out.add(cell("c476-r322-slot-non-null", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char **r322_g_pp;\n"
                + "void r322_s(void) {\n"
                + "  char c = **r322_g_pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r322_g_null;\n"
                + "char **r322_g_pp = &r322_g_null;\n"),
                "r322_s",
                unit("a.c",
                "extern char **r322_g_pp;\n"
                + "void r322_s(void) {\n"
                + "  char c = **r322_g_pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r322_g_real = \"abc\";\n"
                + "char **r322_g_pp = &r322_g_real;\n"),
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
