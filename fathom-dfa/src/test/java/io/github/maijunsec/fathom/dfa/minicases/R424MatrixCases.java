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
 * R424: the capability matrix, hundred-and-tenth edition - the SIZE of a
 * copy that is written as the LENGTH of the string it copies, on the
 * out-of-bounds side.
 *
 * <p>The Juliet CWE-806 family is made of this shape: a buffer is filled
 * with a known number of characters, and a copy of it goes into a smaller
 * buffer with the size of the copy written as {@code strlen(data)}:</p>
 *
 * <pre>
 *   char data[100];
 *   memset(data, 'A', 99);
 *   data[99] = '\0';
 *   char dest[50] = "";
 *   memcpy(dest, data, strlen(data) * sizeof(char));
 * </pre>
 *
 * <p>The size of that copy is a CALL, and the value of a call is not
 * something the string-length walk knew: the walk stopped at the call, so
 * the size stayed unknown and the copy that overflowed the buffer was
 * silent.</p>
 *
 * <p>Five cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r424-strlen-size-scaled} - the size is the length
 *       SCALED: {@code strlen(data) * sizeof(char)}.  The corpus writes it
 *       this way.</li>
 *   <li>{@code c119-r424-strlen-size} - the size is the length itself:
 *       {@code strlen(data)}, and the source is a LITERAL - so the
 *       function holds no other string and no other bound can answer for
 *       it.</li>
 *   <li>{@code c119-r424-strlen-size-other-buffer} - the size is the
 *       length of a string, and the function ALSO holds another string
 *       that was filled with a {@code memset}.  The quiet half is the
 *       same code with a short string: the old engine measured that copy
 *       with the OTHER string's bound and called it an overflow.</li>
 *   <li>{@code c119-r424-strlen-size-wide-scaled} - the WIDE copy: the size
 *       is the wide length scaled by the element size, so the size is a
 *       BYTE count - and the destination's capacity is a byte count too.
 *       It needs the wide length table, which the narrow side of the
 *       round never filled.</li>
 *   <li>{@code c119-r424-strlen-size-control} - the CONTROL: the size is
 *       a CONSTANT, which R318 covered - it has to keep working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how many characters are written
 * into the buffer that is copied.</p>
 */
public final class R424MatrixCases {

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

    private R424MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n";

    /** A source that holds forty characters. */
    private static final String LONG_SOURCE =
            "AAAAABBBBBCCCCC DDDDDEEEEFFFFFGGGGGHHHHH";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the size is the LENGTH of the string, SCALED: the shape
        //    the corpus writes.
        out.add(cell("c119-r424-strlen-size-scaled", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r424strlensizescaled.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data) * sizeof(char));\n"
                        + "}\n"},
                },
                "r424_apply",
                new String[][] {
                    {"r424strlensizescaledquiet.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 49);\n"
                        + "  data[49] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data) * sizeof(char));\n"
                        + "}\n"},
                },
                1, 0));

        // ── the size is the LENGTH itself, and the source is a
        //    LITERAL: the function holds no other string, so no other
        //    bound can answer for it.
        out.add(cell("c119-r424-strlen-size", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r424strlensize.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100] = \"" + LONG_SOURCE + "\";\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                "r424_apply",
                new String[][] {
                    {"r424strlensizequiet.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100] = \"abc\";\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                1, 0));

        // ── the size is the length of ONE string, and the function
        //    ALSO holds another string that a memset filled.  The quiet
        //    half copies three characters - the old engine measured
        //    that copy with the OTHER string's bound, because every
        //    call result shares the base name "call" and the length
        //    table is keyed by the base name.
        out.add(cell("c119-r424-strlen-size-other-buffer", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r424strlenotherbuffer.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char other[100];\n"
                        + "  memset(other, 'A', 99);\n"
                        + "  char data[100] = \"" + LONG_SOURCE + "\";\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                "r424_apply",
                new String[][] {
                    {"r424strlenotherbufferquiet.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char other[100];\n"
                        + "  memset(other, 'A', 99);\n"
                        + "  char data[100] = \"abc\";\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, strlen(data));\n"
                        + "}\n"},
                },
                1, 0));

        // ── the WIDE copy: the size is the wide length SCALED by the
        //    element size, which is a BYTE count - and the
        //    destination's capacity is a byte count too.
        out.add(cell("c119-r424-strlen-size-wide-scaled", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r424strlensizewidescaled.c",
                        "extern void *wmemset(void *d, int c, unsigned long n);\n"
                        + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long wcslen(const wchar_t *s);\n"
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r424_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  data[99] = L'\\0';\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"},
                },
                "r424_apply",
                new String[][] {
                    {"r424strlensizewidescaledquiet.c",
                        "extern void *wmemset(void *d, int c, unsigned long n);\n"
                        + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern unsigned long wcslen(const wchar_t *s);\n"
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r424_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  data[49] = L'\\0';\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                        + "}\n"},
                },
                1, 0));

        // ── the CONTROL: the size is a constant.  The copy is twenty
        //    bytes into a ten-byte buffer - it overflows, and it has
        //    been reported since R318.
        out.add(cell("c119-r424-strlen-size-control", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r424strlensizecontrol.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[10] = \"\";\n"
                        + "  memcpy(dest, data, 20);\n"
                        + "}\n"},
                },
                "r424_apply",
                new String[][] {
                    {"r424strlensizecontrolquiet.c",
                        DECL
                        + "void r424_apply(void) {\n"
                        + "  char data[100];\n"
                        + "  memset(data, 'A', 99);\n"
                        + "  data[99] = '\\0';\n"
                        + "  char dest[50] = \"\";\n"
                        + "  memcpy(dest, data, 20);\n"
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
