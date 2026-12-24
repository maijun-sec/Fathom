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
 * R428: the capability matrix, hundred-and-fifth edition - the LENGTH that
 * travels through a file-scope pointer.
 *
 * <p>A string length is a fact about a buffer, and a buffer behind a
 * file-scope pointer was filled in <em>another</em> function:</p>
 *
 * <pre>
 *   void fill(void) { char *b = alloca(100); memset(b, 'A', 99);
 *                      global = b; }        // the length is established HERE
 *   void sink(void) { char *d = global;    // and read HERE
 *                      memcpy(dest, d, strlen(d)); }
 * </pre>
 *
 * <p>The reader of a length reads the body of ONE function, so the length
 * did not travel - and the copy was measured against nothing.  The whole
 * family of the corpus that hands its data over through a file-scope
 * variable was silent because of it.</p>
 *
 * <p>The table that answers it is a property of the PROGRAM, and it is
 * keyed by the scope key of the variable: a variable with internal linkage
 * is one object per translation unit and a variable with external linkage
 * is one object for the whole program.  So the same table answers for the
 * two sides of a file boundary - and the third cell is that boundary.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r428-global-length-over-capacity} - the NARROW family,
 *       one translation unit: the writer fills ninety-nine characters and
 *       the reader copies them into a fifty byte buffer.</li>
 *   <li>{@code c119-r428-global-length-wide} - the WIDE family: the length
 *       counts WIDE CHARACTERS, and the copy is measured in bytes.</li>
 *   <li>{@code c119-r428-global-length-cross-file} - the writer and the
 *       reader are in two translation units, and the variable has external
 *       linkage, so the two sides meet on one scope key.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how many characters the writer
 * fills in.</p>
 */
public final class R428MatrixCases {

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

    private R428MatrixCases() { }

    /** The declarations the narrow cells share. */
    private static final String DECL_NARROW =
            "extern void *alloca(unsigned long n);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n";

    /** The declarations the wide cells share. */
    private static final String DECL_WIDE =
            "extern void *alloca(unsigned long n);\n"
          + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long wcslen(const wchar_t *s);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the NARROW family, ONE translation unit: the writer fills the
        //    buffer and hands it over through a file-scope variable.
        out.add(cell("c119-r428-global-length-over-capacity", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r428globallength.c",
                        DECL_NARROW
                        + "static char *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n"},
                },
                "r428_sink",
                new String[][] {
                    {"r428globallengthquiet.c",
                        DECL_NARROW
                        + "static char *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n"},
                },
                1, 0));

        // ── the WIDE family: the length counts WIDE CHARACTERS, and the
        //    copy is measured in BYTES - a hundred wide characters are four
        //    hundred bytes, and the destination holds fifty of them.
        out.add(cell("c119-r428-global-length-wide", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r428globalwidlength.c",
                        DECL_WIDE
                        + "static wchar_t *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  wchar_t *data = r428_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n"},
                },
                "r428_sink",
                new String[][] {
                    {"r428globalwidlengthquiet.c",
                        DECL_WIDE
                        + "static wchar_t *r428_global;\n"
                        + "static void r428_sink(void) {\n"
                        + "  wchar_t *data = r428_global;\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "void r428_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  r428_global = data;\n"
                        + "  r428_sink();\n"
                        + "}\n"},
                },
                1, 0));

        // ── the CROSS-FILE family: the writer and the reader are in two
        //    translation units, and the variable has EXTERNAL linkage - so
        //    the two sides meet on ONE scope key, and the table answers
        //    for both.
        out.add(cell("c119-r428-global-length-cross-file", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r428globalcrossa.c",
                        "extern void *alloca(unsigned long n);\n"
                        + "extern void *memset(void *d, int c, unsigned long n);\n"
                        + "char *r428_global;\n"
                        + "void r428_fill(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "}\n"},
                    {"r428globalcrossb.c",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long strlen(const char *s);\n"
                        + "extern char *r428_global;\n"
                        + "void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                "r428_sink",
                new String[][] {
                    {"r428globalcrossaquiet.c",
                        "extern void *alloca(unsigned long n);\n"
                        + "extern void *memset(void *d, int c, unsigned long n);\n"
                        + "char *r428_global;\n"
                        + "void r428_fill(void) {\n"
                        + "  char *data = (char *)alloca(100);\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  r428_global = data;\n"
                        + "}\n"},
                    {"r428globalcrossbquiet.c",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long strlen(const char *s);\n"
                        + "extern char *r428_global;\n"
                        + "void r428_sink(void) {\n"
                        + "  char *data = r428_global;\n"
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
