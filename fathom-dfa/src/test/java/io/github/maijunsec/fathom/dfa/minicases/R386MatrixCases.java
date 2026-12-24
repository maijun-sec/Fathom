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
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker;

/**
 * R386: the capability matrix, seventy-third edition - a leak is a
 * PATH, not a name.
 *
 * <p>The engine used to ask "is this variable ever freed?".  A
 * variable that is freed on ONE path and not on another one answers
 * "yes", and the leak that lives on the other path was never
 * reported.  The Juliet {@code CWE401_Memory_Leak__char_malloc_12}
 * family is exactly that shape: the block is allocated in one arm of
 * a branch and released in one arm of ANOTHER branch, so the path
 * that allocates and does not release leaks the block.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c401-r386-free-on-one-arm} - the corpus shape: the
 *       release happens on one arm only.</li>
 *   <li>{@code c401-r386-release-under-test} - the release happens
 *       under a test of the value it releases.  That is the idiom
 *       "check the result, release it if you got it", and the other
 *       side of the test is the side on which the acquisition never
 *       produced anything - so nothing was leaked there.</li>
 *   <li>{@code c401-r386-release-in-loop-body} - the release sits in
 *       a loop body, and the loop may run zero times.</li>
 *   <li>{@code c401-r386-free-in-the-other-arm} - the release happens
 *       in the arm the allocation did NOT take.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code with the release moved onto the path that was missing it.</p>
 */
public final class R386MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function the finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction,
                        String[][] quietFiles, int quietCount) { }

    private R386MatrixCases() { }

    /** The declarations every unit shares. */
    private static final String DECL =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern int globalReturnsTrueOrFalse(void);\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the corpus flow 12 shape: the release is on one arm ────
        // The twin: both arms release.
        out.add(new Cell("c401-r386-free-on-one-arm",
                new String[][] {
                    { "r386_one_arm.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = 0;\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        data = (char *)malloc(100);\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        data = 0;\n"
                        + "    }\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        ;\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 3, "r386_bad",
                new String[][] {
                    { "r386_one_arm_quiet.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = 0;\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        data = (char *)malloc(100);\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        data = 0;\n"
                        + "    }\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── the release runs under a test of the value ─────────────
        // The twin: the test is on the value the release hands back,
        // so the other side of the test is the side on which nothing
        // was acquired.
        out.add(new Cell("c401-r386-release-under-test",
                new String[][] {
                    { "r386_under_test.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 3, "r386_bad",
                new String[][] {
                    { "r386_under_test_quiet.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    if (data != 0)\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── the release sits in a loop body ───────────────────────
        // The loop may run zero times, so the block can survive the
        // function.  The twin: the release is unconditional.
        out.add(new Cell("c401-r386-release-in-loop-body",
                new String[][] {
                    { "r386_loop.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    while (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 3, "r386_bad",
                new String[][] {
                    { "r386_loop_quiet.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 0));

        // ── the release happens in the other arm ───────────────────
        // The twin: the arm that allocates releases as well.
        out.add(new Cell("c401-r386-free-in-the-other-arm",
                new String[][] {
                    { "r386_other_arm.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = 0;\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        data = (char *)malloc(100);\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 3, "r386_bad",
                new String[][] {
                    { "r386_other_arm_quiet.c", DECL
                        + "void r386_bad(void)\n"
                        + "{\n"
                        + "    char *data = 0;\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        data = (char *)malloc(100);\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    "CWE-401", MemoryLeakChecker.class)
                    .expect(c.reportCount())
                    .message("is not freed on every path")
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-401", MemoryLeakChecker.class)
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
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
                    "CWE-401", MemoryLeakChecker.class)
                    .expect(0);
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-401", MemoryLeakChecker.class)
                    .expect(0);
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
