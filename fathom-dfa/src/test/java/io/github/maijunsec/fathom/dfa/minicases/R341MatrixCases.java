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
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R341: the capability matrix, twenty-eighth edition - the fact that
 * travels with the pointer.
 *
 * <p>CWE-761 is "free a pointer that is not at the start of the
 * buffer".  The local shape - the pointer is advanced in the function
 * that frees it - has been reported since R84.  The cross-function
 * shape - the CALLER advances the pointer and the CALLEE frees it -
 * could not be reported at all, and the reason was not that the
 * analysis could not see the release: the callee sees the release,
 * and the fact that the pointer is not at the start of the buffer
 * lives in the caller's body.</p>
 *
 * <p>The fact now travels the way the allocation kind travels, and the
 * judgement stays where the knowledge is: the caller binds its own
 * argument against the callee's statement ("I release my parameter"),
 * and the finding lands on the caller.  Two callers of one helper get
 * two different verdicts.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r341-advanced-pointer-hands-over} - the caller
 *       advances the pointer and hands it to a helper that frees
 *       it;</li>
 *   <li>{@code c761-r341-advanced-pointer-one-caller-of-two} - two
 *       callers of ONE helper, one of them advancing the pointer: the
 *       finding has to sit on the one that advanced it, and the helper
 *       must not report on itself.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, with the advance removed.</p>
 */
public final class R341MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount) { }

    private R341MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /** The helper that frees what it is given. */
    private static final String RELEASE =
            "static void release(char *p) {\n"
            + "  free(p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The caller advances the pointer and hands it over; the callee
        // frees it.  The quiet twin is the same code with the advance
        // removed - the pointer is still at the start of the buffer.
        out.add(cell("c761-r341-advanced-pointer-hands-over", "CWE-761",
                FreeNonHeapChecker.class,
                unit("mini.c",
                DECL
                + RELEASE
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(16);\n"
                + "  data++;\n"
                + "  release(data);\n"
                + "}\n"),
                "f",
                unit("mini.c",
                DECL
                + RELEASE
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(16);\n"
                + "  release(data);\n"
                + "}\n"),
                1, 0));

        // Two callers of ONE helper.  Only one of them advances the
        // pointer, so only that one is wrong - and the finding has to
        // sit on it.  The helper is called both ways and must not
        // report on itself.
        out.add(cell("c761-r341-advanced-pointer-one-caller-of-two", "CWE-761",
                FreeNonHeapChecker.class,
                unit("mini.c",
                DECL
                + RELEASE
                + "void fresh(void) {\n"
                + "  char *data = (char *)malloc(16);\n"
                + "  release(data);\n"
                + "}\n"
                + "void advanced(void) {\n"
                + "  char *data = (char *)malloc(16);\n"
                + "  data++;\n"
                + "  release(data);\n"
                + "}\n"),
                "advanced",
                unit("mini.c",
                DECL
                + RELEASE
                + "void fresh(void) {\n"
                + "  char *data = (char *)malloc(16);\n"
                + "  release(data);\n"
                + "}\n"
                + "void advanced(void) {\n"
                + "  char *data = (char *)malloc(16);\n"
                + "  release(data);\n"
                + "}\n"),
                1, 0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .function(c.reportFunction());
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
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

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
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
