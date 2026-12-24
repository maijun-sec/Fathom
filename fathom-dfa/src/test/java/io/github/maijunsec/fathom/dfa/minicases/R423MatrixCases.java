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
 * R423: the capability matrix, hundred-and-ninth edition - the COPY whose
 * LENGTH comes from its SOURCE, on the out-of-bounds side.
 *
 * <p>The cross-procedural buffer check works like this: the <b>callee</b>
 * says how many bytes it writes into each of its formal parameters, and
 * the <b>caller</b> compares that with the size of the buffer it passes.
 * The callee could only say it for a copy whose size is an ARGUMENT -
 * {@code memcpy(dst, src, 20)}.  A copy of a STRING has no length
 * argument: the length is the length of the source, and the callee knows
 * its own source.  The callee said nothing, so the caller had nothing to
 * compare, and a helper that copied a long string into a caller's short
 * buffer was silent.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r423-cross-proc-strlen} - the copy of a STRING: the
 *       callee says how long its source is, the caller compares it with
 *       the buffer it passes.</li>
 *   <li>{@code c119-r423-cross-proc-strlen-control} - the CONTROL: the
 *       same shape with a length ARGUMENT, which R318 covered - it has to
 *       keep working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * callee, the same call, and the one thing that differs is the size of
 * the caller's buffer.</p>
 */
public final class R423MatrixCases {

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

    private R423MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern char *strcpy(char *d, const char *s);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n";

    /** The source the callee copies: ninety-nine characters. */
    private static final String SOURCE_99 =
            "  char src[100];\n"
          + "  memset(src, 'C', 99);\n"
          + "  src[99] = '\\0';\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the copy of a STRING: the length is the source's length.
        out.add(cell("c119-r423-cross-proc-strlen", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r423strlen.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + SOURCE_99
                        + "  strcpy(buf, src);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[10];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n"},
                },
                "r423_apply",
                new String[][] {
                    {"r423strlenquiet.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + SOURCE_99
                        + "  strcpy(buf, src);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[200];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── the CONTROL: the same shape with a length ARGUMENT.
        out.add(cell("c119-r423-cross-proc-strlen-control", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r423strlencopycontrol.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + "  char src[32];\n"
                        + "  memset(src, 'C', 32);\n"
                        + "  memcpy(buf, src, 20);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[10];\n"
                        + "  r423_fill(buf);\n"
                        + "}\n"},
                },
                "r423_apply",
                new String[][] {
                    {"r423strlencopycontrolquiet.c",
                        DECL
                        + "static void r423_fill(char *buf) {\n"
                        + "  char src[32];\n"
                        + "  memset(src, 'C', 32);\n"
                        + "  memcpy(buf, src, 20);\n"
                        + "}\n"
                        + "void r423_apply(void) {\n"
                        + "  char buf[64];\n"
                        + "  r423_fill(buf);\n"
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
