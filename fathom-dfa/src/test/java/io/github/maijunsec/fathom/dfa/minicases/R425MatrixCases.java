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
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R425: the capability matrix, hundred-and-twelfth edition - the BASE
 * NAME of a variable is not an identity, on the out-of-bounds side.
 *
 * <p>Two places in the string-length reader took the base name for an
 * identity, and both of them lost a length:</p>
 *
 * <p><b>The cycle guard.</b> Every call result shares the base name
 * {@code call}, so the guard that stops a walk from going in circles
 * called the <i>second</i> call result of a function a repeat - and the
 * walk stopped there, before it reached the allocation that holds the
 * length:</p>
 *
 * <pre>
 *   char *data = (char *)alloca(100);
 *   strncat(dest, data, strlen(data));   // the length of data is 100
 * </pre>
 *
 * <p>The size of that copy is the length of {@code data}, and the length
 * of {@code data} is the size of the allocation - but the walk stopped
 * one call short of it.</p>
 *
 * <p><b>The tables.</b> Two locals of one function can share their base
 * name - a shadowing one, or the same name in two scopes - and the TAC
 * tells them apart by the version ({@code data_0} and {@code data_1}).
 * The table had one entry for the name, and the entry of a set is the
 * TIGHTEST one: the longer of the two strings was measured with the
 * shorter one's bound, and the overflow that was really there was not
 * reported.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r425-alloca-buffer} - the length of the copy is the
 *       length of a buffer that was ALLOCATED.</li>
 *   <li>{@code c119-r425-shadowed-local} - the source of the copy is the
 *       OUTER of two locals that share their base name, and it holds more
 *       characters than the destination can take.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same code, and the one thing that differs is how many characters the
 * source holds.</p>
 */
public final class R425MatrixCases {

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

    private R425MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n"
          + "extern char *strncat(char *d, const char *s, unsigned long n);\n"
          + "extern void *alloca(unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the length of the copy is the length of a buffer that was
        //    ALLOCATED.  The walk has to reach the allocation through a
        //    call result, and the cycle guard used to stop it there.
        out.add(cell("c119-r425-alloca-buffer", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r425allocabuffer.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  char dest[50] = \"\";\n"
                        + "  strncat(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                "r425_apply",
                new String[][] {
                    {"r425allocabufferquiet.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char *data = (char *)alloca(40);\n"
                        + "  char dest[50] = \"\";\n"
                        + "  strncat(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                1, 0));

        // ── the source of the copy is the OUTER of two locals that share
        //    their base name, and it holds ninety-nine characters while
        //    the destination holds fifty.
        out.add(cell("c119-r425-shadowed-local", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r425shadowedlocal.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  {\n"
                        + "    char data[10];\n"
                        + "    memset(data, 'B', 9);\n"
                        + "    data[9] = '\\0';\n"
                        + "  }\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                "r425_apply",
                new String[][] {
                    {"r425shadowedlocalquiet.c",
                        DECL
                        + "void r425_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  {\n"
                        + "    char data[10];\n"
                        + "    memset(data, 'B', 9);\n"
                        + "    data[9] = '\\0';\n"
                        + "  }\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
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
