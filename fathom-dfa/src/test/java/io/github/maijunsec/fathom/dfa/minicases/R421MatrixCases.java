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
 * R421: the capability matrix, hundred-and-seventh edition - the COPY of a
 * FILE-SCOPE pointer, on the NULL side.
 *
 * <p>R420 put the COPY of a file-scope pointer into the IR: the global's
 * record carries the VARIABLE the copy takes its value from.  The NULL side
 * never read that fact - the program-wide slot table gave a copy the value
 * UNKNOWN, so a copy of a pointer to the null pointer pointed at nothing and
 * a copy of a pointer that holds a value that is not null looked like a
 * pointer of unknown provenance.</p>
 *
 * <p>A copy holds what the variable it copies holds: the same value, and
 * the same place.  Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r421-global-copy-points-to} - the PLACE: a copy of a
 *       pointer to the null pointer points at that variable too.</li>
 *   <li>{@code c476-r421-global-copy-value} - the VALUE: the slot a copy
 *       owns holds what the variable it copies holds, so a pointer to the
 *       copy reaches the null pointer.</li>
 *   <li>{@code c476-r421-global-copy-load} - the NON-NULL direction: a copy
 *       of a pointer that holds a value that is not null is not a null
 *       dereference.</li>
 *   <li>{@code c476-r421-global-points-to-control} - the CONTROL: the same
 *       shapes without the copy, which R323 covered - they have to keep
 *       working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * source, the same pointer, the same read - and the one thing that differs
 * is the value the pointer at the bottom holds.</p>
 */
public final class R421MatrixCases {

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
                        String[][] reportFiles, String reportFunction,
                        String[][] quietFiles,
                        int reportCount, int quietCount) { }

    private R421MatrixCases() { }

    /** The reader: the slot of the pointer is read, and the value is used. */
    private static final String READ_SLOT =
            "void r421_apply(void) {\n"
            + "  char **q = %s;\n"
            + "  char *p = *q;\n"
            + "  *p = 'x';\n"
            + "}\n";

    /** The reader: the value behind the pointer is read directly. */
    private static final String READ_VALUE =
            "void r421_apply(void) {\n"
            + "  char c = *%s;\n"
            + "  if (c == 0) { c = 1; }\n"
            + "}\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the PLACE: the copy points at the same variable.
        out.add(cell("c476-r421-global-copy-points-to", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r421copypointsto.c",
                        "static char *r421_g_null = 0;\n"
                        + "static char **r421_g_pp = &r421_g_null;\n"
                        + "static char **r421_g_copy = r421_g_pp;\n"
                        + String.format(READ_SLOT, "r421_g_copy")},
                },
                "r421_apply",
                new String[][] {
                    {"r421copypointstoquiet.c",
                        "static char *r421_g_real = \"abc\";\n"
                        + "static char **r421_g_pp = &r421_g_real;\n"
                        + "static char **r421_g_copy = r421_g_pp;\n"
                        + String.format(READ_SLOT, "r421_g_copy")},
                },
                1, 0));

        // ── the VALUE: the slot the copy owns holds the value.
        out.add(cell("c476-r421-global-copy-value", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r421copyvalue.c",
                        "static char *r421_g_null = 0;\n"
                        + "static char *r421_g_copy = r421_g_null;\n"
                        + "static char **r421_g_pp = &r421_g_copy;\n"
                        + String.format(READ_SLOT, "r421_g_pp")},
                },
                "r421_apply",
                new String[][] {
                    {"r421copyvaluequiet.c",
                        "static char *r421_g_real = \"abc\";\n"
                        + "static char *r421_g_copy = r421_g_real;\n"
                        + "static char **r421_g_pp = &r421_g_copy;\n"
                        + String.format(READ_SLOT, "r421_g_pp")},
                },
                1, 0));

        // ── the NON-NULL direction: the copy of a pointer that is not
        //    null is not a null dereference.
        out.add(cell("c476-r421-global-copy-load", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r421copyload.c",
                        "static char *r421_g_null = 0;\n"
                        + "static char *r421_g_copy = r421_g_null;\n"
                        + String.format(READ_VALUE, "r421_g_copy")},
                },
                "r421_apply",
                new String[][] {
                    {"r421copyloadquiet.c",
                        "static char *r421_g_real = \"abc\";\n"
                        + "static char *r421_g_copy = r421_g_real;\n"
                        + String.format(READ_VALUE, "r421_g_copy")},
                },
                1, 0));

        // ── the CONTROL: the same shapes without the copy.
        out.add(cell("c476-r421-global-points-to-control", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r421pointstocontrol.c",
                        "static char *r421_g_null = 0;\n"
                        + "static char **r421_g_pp = &r421_g_null;\n"
                        + String.format(READ_SLOT, "r421_g_pp")},
                },
                "r421_apply",
                new String[][] {
                    {"r421pointstocontrolquiet.c",
                        "static char *r421_g_real = \"abc\";\n"
                        + "static char **r421_g_pp = &r421_g_real;\n"
                        + String.format(READ_SLOT, "r421_g_pp")},
                },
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
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[][] reportFiles, String reportFunction,
                             String[][] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
    }
}
