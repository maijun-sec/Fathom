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
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;

/**
 * R439: the capability matrix, hundred-and-twenty-fourth edition - the
 * callee that frees the value it returns.
 *
 * <p>A function that frees a pointer and then returns it hands the caller a
 * pointer that no longer names live memory.  The release happened
 * <em>inside</em> the callee, so the call graph is the only place that knows
 * it - and the caller's use of the value is a use after free.  The use
 * after free checker had no way to see it: it only knew about the releases
 * that happen in the caller's own frame or in a callee's own frame.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c416-r439-freed-return} - the result is bound to a variable
 *       and the variable is used afterwards.</li>
 *   <li>{@code c416-r439-freed-return-cast} - the result passes through a
 *       cast on its way to the variable: a cast does not make a new object
 *       (R437), so the copy is the same value.</li>
 *   <li>{@code c416-r439-freed-return-direct} - the result is used
 *       directly, without a variable of its own.</li>
 * </ul>
 *
 * <p>Each cell's quiet half is the TWIN of its report half: the same code,
 * and the one thing that differs is that the pointer is not used after the
 * call - or, in the third cell, that the callee returns a pointer it did
 * not release.</p>
 */
public final class R439MatrixCases {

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

    private R439MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern void use(char *p);\n";

    /** The helper that releases the value it returns. */
    private static final String BAD_HELPER =
            "static char *r439_make_bad(void) {\n"
            + "  char * p = (char *)malloc(10);\n"
            + "  free(p);\n"
            + "  return p;\n"
            + "}\n";

    /** The helper that returns a value it did not release. */
    private static final String LIVE_HELPER =
            "static char *r439_make_live(void) {\n"
            + "  char * p = (char *)malloc(10);\n"
            + "  return p;\n"
            + "}\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The result is bound to a variable, and the variable is used.
        out.add(cell("c416-r439-freed-return", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r439freedreturn.c",
                        DECL
                        + BAD_HELPER
                        + "void r439_writer(void) {\n"
                        + "  char * p = r439_make_bad();\n"
                        + "  use(p);\n"
                        + "}\n"},
                },
                "r439_writer",
                new String[][] {
                    {"r439freedreturnquiet.c",
                        DECL
                        + BAD_HELPER
                        + "void r439_writer(void) {\n"
                        + "  char * p = r439_make_bad();\n"
                        + "}\n"},
                },
                1, 0));

        // ── The result passes through a cast on its way to the variable.
        out.add(cell("c416-r439-freed-return-cast", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r439freedreturncast.c",
                        DECL
                        + "static void *r439_make_bad(void) {\n"
                        + "  void * p = malloc(10);\n"
                        + "  free(p);\n"
                        + "  return p;\n"
                        + "}\n"
                        + "void r439_writer(void) {\n"
                        + "  char * p = (char *)r439_make_bad();\n"
                        + "  use(p);\n"
                        + "}\n"},
                },
                "r439_writer",
                new String[][] {
                    {"r439freedreturncastquiet.c",
                        DECL
                        + "static void *r439_make_bad(void) {\n"
                        + "  void * p = malloc(10);\n"
                        + "  free(p);\n"
                        + "  return p;\n"
                        + "}\n"
                        + "void r439_writer(void) {\n"
                        + "  char * p = (char *)r439_make_bad();\n"
                        + "}\n"},
                },
                1, 0));

        // ── The result is used directly.
        out.add(cell("c416-r439-freed-return-direct", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r439freedreturndirect.c",
                        DECL
                        + BAD_HELPER
                        + "void r439_writer(void) {\n"
                        + "  use(r439_make_bad());\n"
                        + "}\n"},
                },
                "r439_writer",
                new String[][] {
                    {"r439freedreturndirectquiet.c",
                        DECL
                        + LIVE_HELPER
                        + "void r439_writer(void) {\n"
                        + "  use(r439_make_live());\n"
                        + "}\n"},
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
                    .message("PointerUse reached Freed")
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
