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
 * R389: the capability matrix, seventy-fifth edition - a loop that runs
 * is a passage.
 *
 * <p>R386 made the leak a path: the block leaks when there is a path from
 * the allocation to the exit of the function that does NOT release it.
 * The path is read off the CFG, and the CFG has an edge that the program
 * never takes:</p>
 *
 * <pre>
 *   char *data = (char *)malloc(100);
 *   for (k = 0; k &lt; 1; k++) {
 *       free(data);          // the release ALWAYS happens
 *   }
 * </pre>
 *
 * <p>The loop's header branches to its body or to the loop's exit, and the
 * CFG does not say that the "the condition is false" arm is only reachable
 * <em>after</em> the body ran.  A walk that takes that arm reads a path
 * that skips the release, and the checker reports a leak on a program
 * that releases the block on every path.  The Juliet
 * {@code CWE401_Memory_Leak__*__17} family (the "for loops" flow
 * variant) is that shape, and the report landed on the GOOD side of
 * fourteen buckets.</p>
 *
 * <p>The loop's own condition says the opposite: the first evaluation
 * compares {@code 0 < 1}, which holds, so the body runs before the loop
 * can be left.  The exit is reachable only THROUGH the body - and the
 * engine now reads that off the loop's induction triple.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c401-r389-loop-runs-once} - the corpus shape: the bound
 *       is a literal, so the loop runs exactly once and the release
 *       always happens.  The reporting half is the TWIN with a bound the
 *       engine cannot pin down: there the loop may run zero times, and
 *       the leak is real.</li>
 *   <li>{@code c401-r389-loop-runs-zero-times} - the trip count is a
 *       number, and that number is zero: the release never happens.  The
 *       quiet half is the same loop with a bound one step further.</li>
 *   <li>{@code c401-r389-free-under-a-test} - the release sits under a
 *       test of something else: the body always runs, but the release
 *       does not, so the leak is real.</li>
 *   <li>{@code c401-r389-new-in-a-loop} - the C++ shape of the corpus
 *       family: {@code new} and {@code delete}.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the loop's bound (or the release's guard) changed so that the
 * loop's body is not a passage any more.</p>
 */
public final class R389MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function the finding has to sit on
     * @param reportMessage  the message the finding has to carry, or null
     *                      when the cell pins the count only
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction, String reportMessage,
                        String[][] quietFiles, int quietCount) { }

    private R389MatrixCases() { }

    /** The message a finding on a path that misses the release carries. */
    private static final String PATH_MESSAGE =
            "is not freed on every path to the exit";

    /** The declarations every C unit shares. */
    private static final String DECL =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern int globalReturnsTrueOrFalse(void);\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the corpus shape: the bound is a literal ───────────────
        // The twin: the bound is a value the engine cannot pin down,
        // so the loop may run zero times and the release may not
        // happen.
        out.add(new Cell("c401-r389-loop-runs-once",
                new String[][] {
                    { "r389_unknown_bound.c", DECL
                        + "void r389_bad(int n)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    int k;\n"
                        + "    for (k = 0; k < n; k++)\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 3, "r389_bad", PATH_MESSAGE,
                new String[][] {
                    { "r389_known_bound.c", DECL
                        + "void r389_bad(int n)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    int k;\n"
                        + "    for (k = 0; k < 1; k++)\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── the trip count is a number, and the number is zero ────
        // The twin: the bound is one step further, so the loop runs
        // exactly once.
        out.add(new Cell("c401-r389-loop-runs-zero-times",
                new String[][] {
                    { "r389_zero_times.c", DECL
                        + "void r389_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    int k;\n"
                        + "    for (k = 2; k < 2; k++)\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 3, "r389_bad", PATH_MESSAGE,
                new String[][] {
                    { "r389_one_time.c", DECL
                        + "void r389_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    int k;\n"
                        + "    for (k = 2; k < 3; k++)\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── the release sits under a test of something else ───────
        // The body always runs, but the release does not, so the leak
        // is real.  The twin: the release is unconditional.
        out.add(new Cell("c401-r389-free-under-a-test",
                new String[][] {
                    { "r389_guarded_free.c", DECL
                        + "void r389_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    int k;\n"
                        + "    for (k = 0; k < 1; k++)\n"
                        + "    {\n"
                        + "        if (globalReturnsTrueOrFalse())\n"
                        + "        {\n"
                        + "            free(data);\n"
                        + "        }\n"
                        + "    }\n"
                        + "}\n" },
                }, 3, "r389_bad", PATH_MESSAGE,
                new String[][] {
                    { "r389_guarded_free_quiet.c", DECL
                        + "void r389_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    int k;\n"
                        + "    for (k = 0; k < 1; k++)\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── the C++ shape: new and delete ─────────────────────────
        // The twin: the bound is a literal.
        out.add(new Cell("c401-r389-new-in-a-loop",
                new String[][] {
                    { "r389_new.cpp",
                        "void r389_bad(int n)\n"
                        + "{\n"
                        + "    int *data = new int;\n"
                        + "    int k;\n"
                        + "    for (k = 0; k < n; k++)\n"
                        + "    {\n"
                        + "        delete data;\n"
                        + "    }\n"
                        + "}\n" },
                }, 2, "r389_bad", PATH_MESSAGE,
                new String[][] {
                    { "r389_new_quiet.cpp",
                        "void r389_bad(int n)\n"
                        + "{\n"
                        + "    int *data = new int;\n"
                        + "    int k;\n"
                        + "    for (k = 0; k < 1; k++)\n"
                        + "    {\n"
                        + "        delete data;\n"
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
                    .message(c.reportMessage())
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
