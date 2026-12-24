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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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
 * R422: the capability matrix, hundred-and-eighth edition - the SLOT of a
 * FILE-SCOPE pointer, on the NULL side.
 *
 * <p>Reading a file-scope pointer into a local lowers to an ASSIGNMENT -
 * {@code p_0 = g_null_0} - and the checker's global bridge answered one
 * question about it: "is this global WRITTEN null somewhere in the
 * program".  A global that holds the null pointer because of its
 * INITIALIZER, and that nothing ever writes to, is not written null
 * anywhere - and the copy of it was not a null pointer either.  The
 * simplest null dereference in C was silent.</p>
 *
 * <p>A slot that holds the null pointer holds it wherever the program is,
 * so a copy of it is the null pointer wherever the copy is made.  Four
 * cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r422-global-slot-null} - the INITIALIZER is the null
 *       pointer: the copy of the variable is the null pointer.</li>
 *   <li>{@code c476-r422-global-slot-zero} - there is NO INITIALIZER: an
 *       object with static storage duration is zero-initialised, so the
 *       copy is the null pointer.  A different shape of the same
 *       statement, and it has to be read as its own shape.</li>
 *   <li>{@code c476-r422-global-slot-copy} - the COPY of such a variable
 *       holds the null pointer too.</li>
 *   <li>{@code c476-r422-global-written-control} - the CONTROL: the
 *       bridge that was already there - a global that is written null
 *       somewhere - keeps working, and it is the other half of the
 *       distinction: "may hold null" is not "holds null".</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * source, the same pointer, the same read - and the one thing that differs
 * is the value the file-scope slot holds.</p>
 */
public final class R422MatrixCases {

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

    private R422MatrixCases() { }

    /** The reader: the value of the file-scope pointer is copied and used. */
    private static final String READ_SLOT =
            "void r422_apply(void) {\n"
            + "  char *p = %s;\n"
            + "  *p = 'x';\n"
            + "}\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the INITIALIZER is the null pointer.
        out.add(cell("c476-r422-global-slot-null", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r422slotnull.c",
                        "static char *r422_g_null = 0;\n"
                        + String.format(READ_SLOT, "r422_g_null")},
                },
                "r422_apply",
                new String[][] {
                    {"r422slotnullquiet.c",
                        "static char *r422_g_real = \"abc\";\n"
                        + String.format(READ_SLOT, "r422_g_real")},
                },
                1, 0));

        // ── there is NO INITIALIZER: the slot is zero-initialised.
        out.add(cell("c476-r422-global-slot-zero", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r422slotzero.c",
                        "static char *r422_g_zero;\n"
                        + String.format(READ_SLOT, "r422_g_zero")},
                },
                "r422_apply",
                new String[][] {
                    {"r422slotzeroquiet.c",
                        "static char *r422_g_zero = \"abc\";\n"
                        + String.format(READ_SLOT, "r422_g_zero")},
                },
                1, 0));

        // ── the COPY of such a variable holds the null pointer too.
        out.add(cell("c476-r422-global-slot-copy", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r422slotcopy.c",
                        "static char *r422_g_null = 0;\n"
                        + "static char *r422_g_copy = r422_g_null;\n"
                        + String.format(READ_SLOT, "r422_g_copy")},
                },
                "r422_apply",
                new String[][] {
                    {"r422slotcopyquiet.c",
                        "static char *r422_g_real = \"abc\";\n"
                        + "static char *r422_g_copy = r422_g_real;\n"
                        + String.format(READ_SLOT, "r422_g_copy")},
                },
                1, 0));

        // ── the CONTROL: the bridge that was already there - a global
        //    that is WRITTEN null somewhere - keeps working.  It is the
        //    other half of the distinction: "may hold null" is not
        //    "holds null".
        out.add(cell("c476-r422-global-written-control", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r422written.c",
                        "static char *r422_g_written = \"abc\";\n"
                        + "void r422_set(void) { r422_g_written = 0; }\n"
                        + String.format(READ_SLOT, "r422_g_written")},
                },
                "r422_apply",
                new String[][] {
                    {"r422writtenquiet.c",
                        "static char *r422_g_written = \"abc\";\n"
                        + "void r422_set(void) { r422_g_written = \"xyz\"; }\n"
                        + String.format(READ_SLOT, "r422_g_written")},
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
