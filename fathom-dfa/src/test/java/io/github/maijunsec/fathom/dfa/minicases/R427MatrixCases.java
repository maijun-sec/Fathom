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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R427: the capability matrix, hundred-and-fourteenth edition - the SIZE a
 * printf call carries, on the out-of-bounds side.
 *
 * <p>A printf writes into its first argument AT MOST the size its second
 * argument carries:</p>
 *
 * <pre>
 *   char dest[50] = "";
 *   snprintf(dest, strlen(data), "%s", data);   // the size is the length
 * </pre>
 *
 * <p>So the size argument is not a bound on the buffer - it is the
 * program's own statement of how much the call is about to write.  When
 * that statement is larger than what the destination holds, the call
 * writes past the end of the buffer.</p>
 *
 * <p>The whole family was silent: the out-of-bounds checker only ever
 * looked at the copy families, and a printf is not a copy.  The shape of
 * the call - which argument carries the size - now lives in ONE reader
 * ({@code SizeArguments}), because the copy family and the printf family
 * do not put the size in the same place: the third argument against the
 * second.</p>
 *
 * <p>The unit of the size is the unit the capacity has to be read in: a
 * narrow printf counts BYTES and a wide one counts ELEMENTS (wide
 * characters).  A reader that counts a wide size in bytes reports a
 * program that fits - and the two twins of the same shape then disagree
 * about the same program.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r427-printf-size-over-capacity} - the NARROW family:
 *       the size is the length of the source, and the source is longer
 *       than the destination.</li>
 *   <li>{@code c119-r427-wide-printf-size-over-capacity} - the WIDE
 *       family: the size counts wide characters, and it is measured
 *       against the destination's ELEMENT count.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how many characters the source
 * holds.</p>
 */
public final class R427MatrixCases {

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

    private R427MatrixCases() { }

    /** The declarations the narrow cells share. */
    private static final String DECL_NARROW =
            "extern void *alloca(unsigned long n);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n"
          + "extern int snprintf(char *str, unsigned long size, const char *format, ...);\n";

    /** The declarations the wide cells share. */
    private static final String DECL_WIDE =
            "extern void *alloca(unsigned long n);\n"
          + "extern unsigned long wcslen(const wchar_t *s);\n"
          + "extern int swprintf(wchar_t *str, unsigned long maxlen,"
          + " const wchar_t *format, ...);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the NARROW printf family: the size is the length of the
        //    source, and the source is longer than the destination.
        out.add(cell("c119-r427-printf-size-over-capacity", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r427printfcapacity.c",
                        DECL_NARROW
                        + "void r427_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  snprintf(dest, strlen(data), \"%s\", data);\n"
                        + "}\n"},
                },
                "r427_apply",
                new String[][] {
                    {"r427printfcapacityquiet.c",
                        DECL_NARROW
                        + "void r427_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  snprintf(dest, strlen(data), \"%s\", data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── the WIDE printf family: the size counts WIDE CHARACTERS, and
        //    it is measured against the destination's ELEMENT count.  A
        //    reader that counted the size in bytes would compare four
        //    hundred bytes against fifty elements and report a program
        //    that fits.
        out.add(cell("c119-r427-wide-printf-size-over-capacity", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r427wideprintfcapacity.c",
                        DECL_WIDE
                        + "void r427_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  swprintf(dest, wcslen(data), L\"%s\", data);\n"
                        + "}\n"},
                },
                "r427_apply",
                new String[][] {
                    {"r427wideprintfcapacityquiet.c",
                        DECL_WIDE
                        + "void r427_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(40 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  swprintf(dest, wcslen(data), L\"%s\", data);\n"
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
