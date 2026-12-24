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
 * R430: the capability matrix, hundred-and-seventh edition - the copy size
 * that is a LENGTH plus a CONSTANT.
 *
 * <p>The canonical off-by-one idiom writes the size of a copy as the length
 * of the source <em>plus one</em> - the extra byte is the terminator:</p>
 *
 * <pre>
 *   memcpy(dest, source, (strlen(source) + 1) * sizeof(char));
 * </pre>
 *
 * <p>The length of the source was a fact the engine already had; the
 * addition was not, so the size of such a copy was unknown and the
 * overflow - one byte past the end of the destination - was never
 * reported.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r430-strlen-plus-one} - the plain shape: the size is
 *       {@code strlen(source) + 1} and the destination is a local
 *       array.</li>
 *   <li>{@code c119-r430-strlen-plus-one-merged} - the corpus' shape: the
 *       size carries the {@code sizeof} multiplier and the destination is a
 *       pointer that a branch merges.</li>
 *   <li>{@code c119-r430-wcslen-plus-one} - the WIDE family: the length is
 *       a count of wide characters and the size is a count of BYTES, so
 *       the element size is what turns one into the other.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how much room the destination
 * has.</p>
 */
public final class R430MatrixCases {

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

    private R430MatrixCases() { }

    /** The declarations the narrow cells share. */
    private static final String DECL_NARROW =
            "extern unsigned long strlen(const char *s);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n";

    /** The wide cell needs the wide family. */
    private static final String DECL_WIDE =
            "extern unsigned long wcslen(const wchar_t *s);\n"
          + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the plain shape: the size of the copy is the length of the
        //    source plus one byte - the terminator.
        out.add(cell("c119-r430-strlen-plus-one", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r430strlenplusone.c",
                        DECL_NARROW
                        + "void r430_sink(void) {\n"
                        + "  char dest[10];\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(dest, source, strlen(source) + 1);\n"
                        + "}\n"},
                },
                "r430_sink",
                new String[][] {
                    {"r430strlenplusonequiet.c",
                        DECL_NARROW
                        + "void r430_sink(void) {\n"
                        + "  char dest[11];\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(dest, source, strlen(source) + 1);\n"
                        + "}\n"},
                },
                1, 0));

        // ── the corpus' shape: the size carries the sizeof multiplier and
        //    the destination is a pointer that a branch merges.  The bad
        //    side hands over a TEN byte buffer and the good side an
        //    ELEVEN byte one - the copy is ELEVEN bytes either way.
        out.add(cell("c119-r430-strlen-plus-one-merged", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r430strlenplusonemerged.c",
                        DECL_NARROW
                        + "static int r430_staticTrue = 1;\n"
                        + "void r430_sink(void) {\n"
                        + "  char *data;\n"
                        + "  char dataBadBuffer[10];\n"
                        + "  char dataGoodBuffer[10+1];\n"
                        + "  if (r430_staticTrue) {\n"
                        + "    data = dataBadBuffer;\n"
                        + "    data[0] = '\\0';\n"
                        + "  }\n"
                        + "  {\n"
                        + "    char source[10+1] = \"AAAAAAAAAA\";\n"
                        + "    memcpy(data, source,\n"
                        + "           (strlen(source) + 1) * sizeof(char));\n"
                        + "  }\n"
                        + "}\n"},
                },
                "r430_sink",
                new String[][] {
                    {"r430strlenplusonemergedquiet.c",
                        DECL_NARROW
                        + "static int r430_staticTrue = 1;\n"
                        + "void r430_sink(void) {\n"
                        + "  char *data;\n"
                        + "  char dataBadBuffer[10];\n"
                        + "  char dataGoodBuffer[10+1];\n"
                        + "  if (r430_staticTrue) {\n"
                        + "    data = dataGoodBuffer;\n"
                        + "    data[0] = '\\0';\n"
                        + "  }\n"
                        + "  {\n"
                        + "    char source[10+1] = \"AAAAAAAAAA\";\n"
                        + "    memcpy(data, source,\n"
                        + "           (strlen(source) + 1) * sizeof(char));\n"
                        + "  }\n"
                        + "}\n"},
                },
                1, 0));

        // ── the WIDE family: the length is a count of wide characters, the
        //    size is a count of BYTES, and the element size is what turns
        //    one into the other.
        out.add(cell("c119-r430-wcslen-plus-one", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r430wcslenplusone.c",
                        DECL_WIDE
                        + "void r430_sink(void) {\n"
                        + "  wchar_t data[100];\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  wchar_t dest[50];\n"
                        + "  memcpy(dest, data, (wcslen(data) + 1) * sizeof(wchar_t));\n"
                        + "}\n"},
                },
                "r430_sink",
                new String[][] {
                    {"r430wcslenplusonequiet.c",
                        DECL_WIDE
                        + "void r430_sink(void) {\n"
                        + "  wchar_t data[100];\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  wchar_t dest[50];\n"
                        + "  memcpy(dest, data, (wcslen(data) + 1) * sizeof(wchar_t));\n"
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
