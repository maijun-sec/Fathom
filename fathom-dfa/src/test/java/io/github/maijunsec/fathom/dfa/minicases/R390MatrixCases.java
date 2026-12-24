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
 * R390: the capability matrix, seventy-sixth edition - a {@code new} hands
 * back an object, not a hole.
 *
 * <p>The narrow CWE-476 checker asks one question: <em>may this pointer be
 * null?</em>  Its private test for "no" knew the null literal and
 * {@code &x}, and it did not know the allocation - so a pointer that the
 * program had just allocated was reported as a null dereference:</p>
 *
 * <pre>
 *   char *data = new char;
 *   char c = *data;          // reported - and the pointer cannot be null
 * </pre>
 *
 * <p>A C++ {@code new} expression either creates the object or throws: it
 * never hands back a null pointer.  The stack allocation was already known
 * to the engine - {@code Alloca} is the address of an object - and the heap
 * allocation was not, so the engine knew half of what an allocation means.
 * The null channel now knows both, and the narrow checker asks that
 * channel instead of its own test.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r390-new-result} - the plain read: {@code *data}.</li>
 *   <li>{@code c476-r390-new-copy} - the pointer travels one copy
 *       further: {@code char *p = data; *p;}.</li>
 *   <li>{@code c476-r390-new-element} - the element read: {@code data[0]},
 *       which lowers to a step plus a load and is reported twice when the
 *       pointer may be null.</li>
 *   <li>{@code c476-r390-new-member} - the member read: {@code s-&gt;c},
 *       which lowers to a load of the whole object.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code with
 * the pointer taken from a {@code new} instead of from the null pointer.
 * The two halves differ in one line, and that line is the whole round.</p>
 */
public final class R390MatrixCases {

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

    private R390MatrixCases() { }

    /** The message a null dereference carries. */
    private static final String NULL_MESSAGE = "NULL pointer dereference";

    /** The function every cell's finding has to sit on. */
    private static final String FN = "r390_bad";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the plain read ─────────────────────────────────────────
        // The twin: the pointer comes from a `new`, and a `new` cannot
        // hand back a null pointer.
        out.add(new Cell("c476-r390-new-result",
                new String[][] {
                    { "r390_null.cpp",
                        "void r390_bad(void)\n"
                        + "{\n"
                        + "    char *data = NULL;\n"
                        + "    char c = *data;\n"
                        + "}\n" },
                }, 1, FN, NULL_MESSAGE,
                new String[][] {
                    { "r390_new.cpp",
                        "void r390_bad(void)\n"
                        + "{\n"
                        + "    char *data = new char;\n"
                        + "    char c = *data;\n"
                        + "}\n" },
                }, 0));

        // ── the pointer travels one copy further ────────────────────
        // The copy carries the value, so the copy is not null either.
        out.add(new Cell("c476-r390-new-copy",
                new String[][] {
                    { "r390_null_copy.cpp",
                        "void r390_bad(void)\n"
                        + "{\n"
                        + "    char *data = NULL;\n"
                        + "    char *p = data;\n"
                        + "    char c = *p;\n"
                        + "}\n" },
                }, 1, FN, NULL_MESSAGE,
                new String[][] {
                    { "r390_new_copy.cpp",
                        "void r390_bad(void)\n"
                        + "{\n"
                        + "    char *data = new char;\n"
                        + "    char *p = data;\n"
                        + "    char c = *p;\n"
                        + "}\n" },
                }, 0));

        // ── the element read ───────────────────────────────────────
        // The element read lowers to a step plus a load, and the step is
        // a dereference of its own - so the shape is reported twice
        // when the pointer may be null.
        out.add(new Cell("c476-r390-new-element",
                new String[][] {
                    { "r390_null_element.cpp",
                        "void r390_bad(void)\n"
                        + "{\n"
                        + "    char *data = NULL;\n"
                        + "    char c = data[0];\n"
                        + "}\n" },
                }, 2, FN, NULL_MESSAGE,
                new String[][] {
                    { "r390_new_element.cpp",
                        "void r390_bad(void)\n"
                        + "{\n"
                        + "    char *data = new char;\n"
                        + "    char c = data[0];\n"
                        + "}\n" },
                }, 0));

        // ── the member read ────────────────────────────────────────
        // The member read lowers to a load of the whole object, so the
        // pointer the read goes through is the object pointer itself.
        out.add(new Cell("c476-r390-new-member",
                new String[][] {
                    { "r390_null_member.cpp",
                        "struct r390_s { char c; };\n"
                        + "void r390_bad(void)\n"
                        + "{\n"
                        + "    struct r390_s *s = NULL;\n"
                        + "    char c = s->c;\n"
                        + "}\n" },
                }, 1, FN, NULL_MESSAGE,
                new String[][] {
                    { "r390_new_member.cpp",
                        "struct r390_s { char c; };\n"
                        + "void r390_bad(void)\n"
                        + "{\n"
                        + "    struct r390_s *s = new r390_s;\n"
                        + "    char c = s->c;\n"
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
                    "CWE-476", NullPointerDereferenceNarrowChecker.class)
                    .expect(c.reportCount())
                    .message(c.reportMessage())
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-476", NullPointerDereferenceNarrowChecker.class)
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
                    "CWE-476", NullPointerDereferenceNarrowChecker.class)
                    .expect(0);
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-476", NullPointerDereferenceNarrowChecker.class)
                    .expect(0);
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
