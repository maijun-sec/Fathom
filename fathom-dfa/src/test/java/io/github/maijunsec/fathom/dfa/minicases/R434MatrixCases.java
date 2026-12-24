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
 * R434: the capability matrix, hundred-and-nineteenth edition - the size of
 * a copy that is written as a LENGTH.
 *
 * <p>The corpus does not write the size of its copies as a number:</p>
 *
 * <pre>
 *   memcpy(dst, src, (strlen(src) + 1) * sizeof(char));
 *   strncpy(dst, src, strlen(src) + 1);
 * </pre>
 *
 * <p>It writes the LENGTH of the source, with or without the terminator.
 * The length is a fact the program has - the string bound tracker holds it
 * - so the size of such a copy is known too, as an upper bound.</p>
 *
 * <p>The side that makes the STATEMENT about a formal parameter - "this
 * many bytes are written into my parameter" - used to ask only the
 * constant facts, and a length is not a constant.  So a helper that copied
 * eleven bytes into a caller's ten-byte buffer said <b>nothing</b>, and the
 * caller had nothing to compare.  The fold is now read by the one reader of
 * the shape, which the out-of-bounds checker asks at the sink too.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r434-symbolic-memcpy} - the copy of bytes, and the
 *       size is the length of the source times the element size.</li>
 *   <li>{@code c119-r434-symbolic-strncpy} - the bounded copy, and the size
 *       is the length of the source plus the terminator.</li>
 *   <li>{@code c119-r434-symbolic-wide-memcpy} - the same, with a WIDE
 *       source: the length counts ELEMENTS and the capacity counts
 *       BYTES.</li>
 *   <li>{@code c119-r434-symbolic-wide-strncpy} - the wide bounded copy.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how much room the destination
 * has.</p>
 */
public final class R434MatrixCases {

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

    private R434MatrixCases() { }

    /** The declarations the narrow cells share. */
    private static final String NARROW_DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
            + "extern char *strncpy(char *d, const char *s, unsigned long n);\n"
            + "extern unsigned long strlen(const char *s);\n";

    /** The declarations the wide cells share. */
    private static final String WIDE_DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
            + "extern wchar_t *wcsncpy(wchar_t *d, const wchar_t *s, unsigned long n);\n"
            + "extern unsigned long wcslen(const wchar_t *s);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The copy of bytes, and the size is the length of the source
        //    times the element size: eleven bytes into ten.
        out.add(cell("c119-r434-symbolic-memcpy", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r434symbolicmemcpy.c",
                        NARROW_DECL
                        + "static void r434_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, (strlen(source) + 1) * sizeof(char));\n"
                        + "}\n"
                        + "static void r434_mid(char * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  char buf[10];\n"
                        + "  r434_mid(buf);\n"
                        + "}\n"},
                },
                "r434_writer",
                new String[][] {
                    {"r434symbolicmemcpyquiet.c",
                        NARROW_DECL
                        + "static void r434_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, (strlen(source) + 1) * sizeof(char));\n"
                        + "}\n"
                        + "static void r434_mid(char * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  char buf[11];\n"
                        + "  r434_mid(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The bounded copy, and the size is the length of the source plus
        //    the terminator - and no element size is written down.
        out.add(cell("c119-r434-symbolic-strncpy", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r434symbolicstrncpy.c",
                        NARROW_DECL
                        + "static void r434_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strncpy(data, source, strlen(source) + 1);\n"
                        + "}\n"
                        + "static void r434_mid(char * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  char buf[10];\n"
                        + "  r434_mid(buf);\n"
                        + "}\n"},
                },
                "r434_writer",
                new String[][] {
                    {"r434symbolicstrncpyquiet.c",
                        NARROW_DECL
                        + "static void r434_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strncpy(data, source, strlen(source) + 1);\n"
                        + "}\n"
                        + "static void r434_mid(char * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  char buf[11];\n"
                        + "  r434_mid(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The WIDE copy: the length counts ELEMENTS and the capacity of
        //    the buffer counts BYTES, so the two have to meet.
        out.add(cell("c119-r434-symbolic-wide-memcpy", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r434symbolicwidememcpy.c",
                        WIDE_DECL
                        + "static void r434_sink(wchar_t * data) {\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, (wcslen(source) + 1) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "static void r434_mid(wchar_t * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  wchar_t buf[10];\n"
                        + "  r434_mid(buf);\n"
                        + "}\n"},
                },
                "r434_writer",
                new String[][] {
                    {"r434symbolicwidememcpyquiet.c",
                        WIDE_DECL
                        + "static void r434_sink(wchar_t * data) {\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, (wcslen(source) + 1) * sizeof(wchar_t));\n"
                        + "}\n"
                        + "static void r434_mid(wchar_t * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  wchar_t buf[11];\n"
                        + "  r434_mid(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The WIDE bounded copy: the size counts ELEMENTS, and the
        //    element size is what turns them into bytes.
        out.add(cell("c119-r434-symbolic-wide-strncpy", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r434symbolicwidestrcncpy.c",
                        WIDE_DECL
                        + "static void r434_sink(wchar_t * data) {\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcsncpy(data, source, wcslen(source) + 1);\n"
                        + "}\n"
                        + "static void r434_mid(wchar_t * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  wchar_t buf[10];\n"
                        + "  r434_mid(buf);\n"
                        + "}\n"},
                },
                "r434_writer",
                new String[][] {
                    {"r434symbolicwidestrcncpyquiet.c",
                        WIDE_DECL
                        + "static void r434_sink(wchar_t * data) {\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcsncpy(data, source, wcslen(source) + 1);\n"
                        + "}\n"
                        + "static void r434_mid(wchar_t * data) {\n"
                        + "  r434_sink(data);\n"
                        + "}\n"
                        + "void r434_writer(void) {\n"
                        + "  wchar_t buf[11];\n"
                        + "  r434_mid(buf);\n"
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
