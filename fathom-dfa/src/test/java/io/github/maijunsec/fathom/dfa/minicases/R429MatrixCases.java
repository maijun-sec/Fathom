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
 * R429: the capability matrix, hundred-and-sixth edition - the WIDE
 * CHARACTER LITERAL that a file with a macro used to lose.
 *
 * <p>A file that defines a macro goes through the textual expander, and the
 * expander tokenized a wide character literal as two tokens:</p>
 *
 * <pre>
 *   wmemset(data, L'A', 99);   -&gt;   wmemset(data, L 'A', 99);
 * </pre>
 *
 * <p>That is a syntactic split - CDT sees an unknown identifier followed by a
 * stray character literal, the enclosing statement becomes a problem
 * statement, and the statement is <em>dropped from the IR</em>.  The fill
 * that establishes the length of a wide string was therefore invisible, and
 * the engine was left with the CAPACITY of the buffer: a program that fits
 * was measured against the capacity, and the good side of the corpus family
 * was reported.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r429-wide-literal-macro} - the WIDE family, one
 *       translation unit that defines a macro: the writer fills ninety-nine
 *       wide characters and the reader copies them into a fifty element
 *       buffer.</li>
 *   <li>{@code c119-r429-wide-literal-cross-file} - the writer and the
 *       reader are in two translation units, and the variable has external
 *       linkage, so the two sides meet on one scope key.</li>
 *   <li>{@code c119-r429-wide-printf-macro} - the WIDE PRINTF family: the
 *       size of a wide printf is a count of ELEMENTS, not of bytes.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how many characters the writer
 * fills in.</p>
 */
public final class R429MatrixCases {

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

    private R429MatrixCases() { }

    /** The declarations the wide cells share. */
    private static final String DECL_WIDE =
            "extern void *alloca(unsigned long n);\n"
          + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long wcslen(const wchar_t *s);\n";

    /** The wide printf cell needs the printf itself. */
    private static final String DECL_WIDE_PRINTF =
            DECL_WIDE
          + "extern int swprintf(wchar_t *s, unsigned long n,"
          + " const wchar_t *fmt, ...);\n";

    /**
     * The macro block the corpus' wide files carry.
     *
     * <p>It is not used in the translation unit that declares it - that is
     * exactly the corpus' shape (the writer's file declares the macro, the
     * reader's file uses it) - and its presence is what sends the file
     * through the textual expander.</p>
     */
    private static final String MACRO_BLOCK =
            "#ifdef _WIN32\n"
          + "#define SNPRINTF _snwprintf\n"
          + "#else\n"
          + "#define SNPRINTF snprintf\n"
          + "#endif\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the WIDE family, ONE translation unit: the file defines a
        //    macro, the writer fills a wide buffer and hands it over
        //    through a file-scope variable.
        out.add(cell("c119-r429-wide-literal-macro", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r429widefill.c",
                        DECL_WIDE
                        + MACRO_BLOCK
                        + "static wchar_t *r429_global;\n"
                        + "static void r429_sink(void) {\n"
                        + "  wchar_t *data = r429_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "void r429_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  r429_global = data;\n"
                        + "  r429_sink();\n"
                        + "}\n"},
                },
                "r429_sink",
                new String[][] {
                    {"r429widefillquiet.c",
                        DECL_WIDE
                        + MACRO_BLOCK
                        + "static wchar_t *r429_global;\n"
                        + "static void r429_sink(void) {\n"
                        + "  wchar_t *data = r429_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "void r429_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  r429_global = data;\n"
                        + "  r429_sink();\n"
                        + "}\n"},
                },
                1, 0));

        // ── the CROSS-FILE family: the writer's translation unit defines the
        //    macro, the reader's translation unit is a different file, and
        //    the variable has EXTERNAL linkage - so the two sides meet on
        //    ONE scope key.
        out.add(cell("c119-r429-wide-literal-cross-file", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r429widecrossa.c",
                        DECL_WIDE
                        + MACRO_BLOCK
                        + "wchar_t *r429_global;\n"
                        + "void r429_fill(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  r429_global = data;\n"
                        + "}\n"},
                    {"r429widecrossb.c",
                        DECL_WIDE
                        + "extern wchar_t *r429_global;\n"
                        + "void r429_sink(void) {\n"
                        + "  wchar_t *data = r429_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"},
                },
                "r429_sink",
                new String[][] {
                    {"r429widecrossaquiet.c",
                        DECL_WIDE
                        + MACRO_BLOCK
                        + "wchar_t *r429_global;\n"
                        + "void r429_fill(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  r429_global = data;\n"
                        + "}\n"},
                    {"r429widecrossbquiet.c",
                        DECL_WIDE
                        + "extern wchar_t *r429_global;\n"
                        + "void r429_sink(void) {\n"
                        + "  wchar_t *data = r429_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"},
                },
                1, 0));

        // ── the WIDE PRINTF family: the size of a wide printf is a count of
        //    ELEMENTS (wide characters), and the destination's capacity is
        //    read in the same unit.
        out.add(cell("c119-r429-wide-printf-macro", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r429wideprintf.c",
                        DECL_WIDE_PRINTF
                        + MACRO_BLOCK
                        + "static wchar_t *r429_global;\n"
                        + "static void r429_sink(void) {\n"
                        + "  wchar_t *data = r429_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  swprintf(dest, wcslen(data), L\"%s\", data);\n"
                        + "}\n"
                        + "void r429_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  r429_global = data;\n"
                        + "  r429_sink();\n"
                        + "}\n"},
                },
                "r429_sink",
                new String[][] {
                    {"r429wideprintfquiet.c",
                        DECL_WIDE_PRINTF
                        + MACRO_BLOCK
                        + "static wchar_t *r429_global;\n"
                        + "static void r429_sink(void) {\n"
                        + "  wchar_t *data = r429_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  swprintf(dest, wcslen(data), L\"%s\", data);\n"
                        + "}\n"
                        + "void r429_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  r429_global = data;\n"
                        + "  r429_sink();\n"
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
