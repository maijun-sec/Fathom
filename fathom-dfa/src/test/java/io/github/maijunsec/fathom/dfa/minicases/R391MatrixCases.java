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
 * R391: the capability matrix, seventy-seventh edition - a carrier is not
 * a place.
 *
 * <p>The leak checker's value-level rule (R388) asks whether the VALUE of an
 * allocation is lost: the name may be freed and the block still leak, when
 * the release frees another value of the same name.  The rule walks the
 * carriers of the value - every variable that holds it - and asks whether
 * every one of them is overwritten.</p>
 *
 * <p>That question has no answer for a value that travelled through a cast.
 * The TAC names every cast {@code cast} and recycles the name, so a cast is
 * never overwritten by anything: the answer is "no" for every such value,
 * and the rule stays silent on the whole shape:</p>
 *
 * <pre>
 *   data = (char *)malloc(10);   // call_0 = malloc(10)
 *                                 // cast_0 = (char *)call_0
 *                                 // data_0 = cast_0
 *   data = getPointer();          // data_1 = call_1  - the value is gone
 *   free(data);                   // free(data_1)    - the OTHER value is freed
 * </pre>
 *
 * <p>The block that {@code malloc} handed back is never released, and the
 * name {@code data} is freed - so the name-level rule is quiet and the
 * value-level rule has to speak.  It could not: the cast in the chain was
 * counted as a carrier, and a cast is never overwritten.</p>
 *
 * <p>The carriers and the PLACES are two things.  A carrier is any variable
 * that holds the value; a place is a carrier the value is not copied out of
 * again - the end of the copy chain.  Only a place can lose the value,
 * because the value in a temporary is copied on into the next carrier.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c401-r391-cast-temp} - the straight-line shape: the value
 *       is overwritten by another pointer and the release frees that
 *       other pointer.</li>
 *   <li>{@code c401-r391-overwritten-by-null} - the value is overwritten by
 *       the null pointer, and the release frees the null.</li>
 *   <li>{@code c401-r391-overwritten-in-live-arm} - the corpus shape: the
 *       overwrite happens in an arm that always runs.</li>
 *   <li>{@code c401-r391-two-allocations} - the CONTROL: two allocations
 *       and one overwrite.  It carried two casts, so the old rule saw a
 *       later cast and the shape worked by accident - the cell pins that
 *       the fix does not change it.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code with
 * the release of the first block moved in front of the assignment.</p>
 */
public final class R391MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function the finding has to sit on
     * @param reportMessage  the message the finding has to carry, or null
     *                       when the cell pins the count only
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction, String reportMessage,
                        String[][] quietFiles, int quietCount) { }

    private R391MatrixCases() { }

    /** The message the finding of a lost value carries. */
    private static final String LOST_MESSAGE =
            "is overwritten before it is released";

    /** The function every cell's finding has to sit on. */
    private static final String FN = "r391_bad";

    /** The declarations every C unit shares. */
    private static final String DECL =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern char *getPointer(void);\n";

    /** A function that always runs - the live arm of the corpus shape. */
    private static final String ALWAYS_TRUE =
            "static int alwaysTrue(void)\n"
            + "{\n"
            + "    return 1;\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the straight-line shape: one cast in the chain ─────────
        // The twin: the release comes before the assignment, so the
        // block the allocation handed back is the block the release
        // frees.
        out.add(new Cell("c401-r391-cast-temp",
                new String[][] {
                    { "r391_cast_temp.c", DECL
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(10);\n"
                        + "    data = getPointer();\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 1, FN, LOST_MESSAGE,
                new String[][] {
                    { "r391_cast_temp_quiet.c", DECL
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(10);\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 0));

        // ── the value is overwritten by the null pointer ───────────
        // The twin: the release comes first, and the null comes after.
        out.add(new Cell("c401-r391-overwritten-by-null",
                new String[][] {
                    { "r391_null_overwrite.c", DECL
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(10);\n"
                        + "    data = 0;\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 1, FN, LOST_MESSAGE,
                new String[][] {
                    { "r391_null_overwrite_quiet.c", DECL
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(10);\n"
                        + "    free(data);\n"
                        + "    data = 0;\n"
                        + "}\n" },
                }, 0));

        // ── the corpus shape: the overwrite is in a live arm ───────
        // The twin: the release comes before the assignment.
        out.add(new Cell("c401-r391-overwritten-in-live-arm",
                new String[][] {
                    { "r391_live_arm.c", DECL + ALWAYS_TRUE
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(10);\n"
                        + "    if (alwaysTrue())\n"
                        + "    {\n"
                        + "        data = getPointer();\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 1, FN, LOST_MESSAGE,
                new String[][] {
                    { "r391_live_arm_quiet.c", DECL + ALWAYS_TRUE
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(10);\n"
                        + "    if (alwaysTrue())\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "        data = getPointer();\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── the control: two casts in the chain ────────────────────
        // The shape worked before the round: two allocations, two casts,
        // and the second cast overwrote the first one - so the old rule
        // saw a later cast and the cell is green on both sides.
        out.add(new Cell("c401-r391-two-allocations",
                new String[][] {
                    { "r391_two_allocations.c", DECL
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *a = (char *)malloc(10);\n"
                        + "    char *b = (char *)malloc(10);\n"
                        + "    a = b;\n"
                        + "    free(a);\n"
                        + "}\n" },
                }, 1, FN, LOST_MESSAGE,
                new String[][] {
                    { "r391_two_allocations_quiet.c", DECL
                        + "void r391_bad(void)\n"
                        + "{\n"
                        + "    char *a = (char *)malloc(10);\n"
                        + "    char *b = (char *)malloc(10);\n"
                        + "    free(a);\n"
                        + "    free(b);\n"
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
