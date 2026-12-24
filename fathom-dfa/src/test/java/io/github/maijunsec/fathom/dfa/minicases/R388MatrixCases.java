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
 * R388: the capability matrix, seventy-fourth edition - a NAME is not a
 * VALUE.
 *
 * <p>The leak checker asks about names: "the variable {@code data} is
 * freed" is one fact, and the corpus is built on it.  A name is not a
 * value, though.  The corpus' own
 * {@code CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle}
 * family is the shape that shows the difference:</p>
 *
 * <pre>
 *   data = fopen("BadSource_fopen.txt", "w+");   // the first handle
 *   if (globalReturnsTrue()) {
 *       data = fopen("BadSink_fopen.txt", "w+");  // the NAME is overwritten
 *       if (data != NULL) fclose(data);          // the SECOND handle is closed
 *   }
 * </pre>
 *
 * <p>The name is freed and the checker is quiet, but the handle that was
 * allocated first is gone: the assignment threw it away.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c401-r388-overwritten-value} - the plain shape: the
 *       variable is assigned a second block and the first one is
 *       never released.</li>
 *   <li>{@code c401-r388-overwritten-in-live-arm} - the corpus shape:
 *       the assignment happens in an arm that always runs, and the
 *       release frees the second block.</li>
 *   <li>{@code c401-r388-new-overwritten} - the C++ shape: the same
 *       thing with {@code new} and {@code delete}.</li>
 *   <li>{@code c401-r388-value-kept-in-a-copy} - the GUARD cell: the
 *       value is still held by a copy, so the block is not lost - and
 *       the cell pins the COUNT, because a reader that lost the value
 *       anyway would report it twice.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the release of the first block moved in front of the
 * assignment.</p>
 */
public final class R388MatrixCases {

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

    private R388MatrixCases() { }

    /** The message the finding of a lost value carries. */
    private static final String LOST_MESSAGE =
            "is overwritten before it is released";

    /** The declarations every C unit shares. */
    private static final String DECL =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long n);\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the plain shape: the variable is assigned twice ───────
        // The twin: the first block is released before the assignment.
        out.add(new Cell("c401-r388-overwritten-value",
                new String[][] {
                    { "r388_overwrite.c", DECL
                        + "void r388_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    data = (char *)malloc(200);\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 1, "r388_bad", LOST_MESSAGE,
                new String[][] {
                    { "r388_overwrite_quiet.c", DECL
                        + "void r388_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    data = (char *)malloc(200);\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 0));

        // ── the corpus shape: the assignment is in a live arm ────
        // The twin: the release comes before the assignment.
        out.add(new Cell("c401-r388-overwritten-in-live-arm",
                new String[][] {
                    { "r388_live_arm.c", DECL
                        + "static int alwaysTrue(void)\n"
                        + "{\n"
                        + "    return 1;\n"
                        + "}\n"
                        + "void r388_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    if (alwaysTrue())\n"
                        + "    {\n"
                        + "        data = (char *)malloc(200);\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 1, "r388_bad", LOST_MESSAGE,
                new String[][] {
                    { "r388_live_arm_quiet.c", DECL
                        + "static int alwaysTrue(void)\n"
                        + "{\n"
                        + "    return 1;\n"
                        + "}\n"
                        + "void r388_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    if (alwaysTrue())\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "        data = (char *)malloc(200);\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── the C++ shape: new and delete ─────────────────────────
        // The twin: the first block is deleted before the assignment.
        out.add(new Cell("c401-r388-new-overwritten",
                new String[][] {
                    { "r388_new.cpp",
                        "void r388_bad()\n"
                        + "{\n"
                        + "    int *data = new int;\n"
                        + "    data = new int;\n"
                        + "    delete data;\n"
                        + "}\n" },
                }, 1, "r388_bad", LOST_MESSAGE,
                new String[][] {
                    { "r388_new_quiet.cpp",
                        "void r388_bad()\n"
                        + "{\n"
                        + "    int *data = new int;\n"
                        + "    delete data;\n"
                        + "    data = new int;\n"
                        + "    delete data;\n"
                        + "}\n" },
                }, 0));

        // ── the guard cell: the value is still held by a copy ────
        // The twin: the copy is released as well.
        out.add(new Cell("c401-r388-value-kept-in-a-copy",
                new String[][] {
                    { "r388_copy.c", DECL
                        + "void r388_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    char *keep = data;\n"
                        + "    data = (char *)malloc(200);\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 1, "r388_bad", null,
                new String[][] {
                    { "r388_copy_quiet.c", DECL
                        + "void r388_bad(void)\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    char *keep = data;\n"
                        + "    data = (char *)malloc(200);\n"
                        + "    free(keep);\n"
                        + "    free(data);\n"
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
