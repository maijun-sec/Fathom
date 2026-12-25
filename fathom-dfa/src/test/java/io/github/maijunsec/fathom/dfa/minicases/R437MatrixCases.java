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
 * R437: the capability matrix, hundred-and-twenty-second edition - a cast
 * carries the unit of what it casts.
 *
 * <p>A cast does not make a new object: {@code cast_0 = (wchar*) call_0}
 * names the same memory as {@code call_0}.  The summary reads the SIZE of
 * the region through the cast - the number was right - but its UNIT was
 * read by name, and the cast variable is not in that table, so the unit
 * came back UNKNOWN.  A size whose unit is not known counts ELEMENTS, and
 * a byte count was multiplied by the element size: a wide buffer was four
 * times too large, and the copy that overflowed it was not reported.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c121-r437-cast-wide-alloca} - a wide buffer taken from the
 *       stack allocator, with the pointer moved before it.</li>
 *   <li>{@code c121-r437-cast-wide-malloc} - the same, from the heap.</li>
 *   <li>{@code c121-r437-cast-narrow-alloca} - the narrow shape, which the
 *       round does NOT change (a narrow element is one byte, so the two
 *       readings of the capacity are the same number).</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is that the pointer is NOT moved
 * before the buffer.</p>
 */
public final class R437MatrixCases {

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

    private R437MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *alloca(unsigned long n);\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern void *wcscpy(wchar_t *d, const wchar_t *s);\n"
            + "extern void *strcpy(char *d, const char *s);\n";

    /** The wide sink: it copies ninety-nine wide characters. */
    private static final String WIDE_SINK =
            "static void r437_wide_sink(wchar_t *data) {\n"
            + "  wchar_t source[99];\n"
            + "  wcscpy(data, source);\n"
            + "}\n";

    /** The narrow sink: it copies ninety-nine characters. */
    private static final String NARROW_SINK =
            "static void r437_narrow_sink(char *data) {\n"
            + "  char source[99];\n"
            + "  strcpy(data, source);\n"
            + "}\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The wide buffer comes from the stack allocator.
        out.add(cell("c121-r437-cast-wide-alloca", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r437castwidealloca.c",
                        DECL
                        + WIDE_SINK
                        + "void r437_writer(void) {\n"
                        + "  wchar_t * buf = (wchar_t *)alloca(400);\n"
                        + "  wchar_t * data = buf - 8;\n"
                        + "  r437_wide_sink(data);\n"
                        + "}\n"},
                },
                "r437_writer",
                new String[][] {
                    {"r437castwideallocaquiet.c",
                        DECL
                        + WIDE_SINK
                        + "void r437_writer(void) {\n"
                        + "  wchar_t * buf = (wchar_t *)alloca(400);\n"
                        + "  r437_wide_sink(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The wide buffer comes from the heap.
        out.add(cell("c121-r437-cast-wide-malloc", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r437castwidemalloc.c",
                        DECL
                        + WIDE_SINK
                        + "void r437_writer(void) {\n"
                        + "  wchar_t * buf = (wchar_t *)malloc(400);\n"
                        + "  wchar_t * data = buf - 8;\n"
                        + "  r437_wide_sink(data);\n"
                        + "}\n"},
                },
                "r437_writer",
                new String[][] {
                    {"r437castwidemallocquiet.c",
                        DECL
                        + WIDE_SINK
                        + "void r437_writer(void) {\n"
                        + "  wchar_t * buf = (wchar_t *)malloc(400);\n"
                        + "  r437_wide_sink(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The narrow shape: the round does not change it.
        out.add(cell("c121-r437-cast-narrow-alloca", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r437castnarrowalloca.c",
                        DECL
                        + NARROW_SINK
                        + "void r437_writer(void) {\n"
                        + "  char * buf = (char *)alloca(100);\n"
                        + "  char * data = buf - 8;\n"
                        + "  r437_narrow_sink(data);\n"
                        + "}\n"},
                },
                "r437_writer",
                new String[][] {
                    {"r437castnarrowallocaquiet.c",
                        DECL
                        + NARROW_SINK
                        + "void r437_writer(void) {\n"
                        + "  char * buf = (char *)alloca(100);\n"
                        + "  r437_narrow_sink(buf);\n"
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
