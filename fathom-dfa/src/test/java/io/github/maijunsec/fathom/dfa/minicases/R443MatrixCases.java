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
 * R443: the capability matrix, hundred-and-twenty-eighth edition - the
 * buffer a callee hands back through a REFERENCE parameter.
 *
 * <p>A buffer does not have to come back through a return value - a C++
 * reference parameter is a second way home, and the Juliet corpus uses it:
 * {@code void badSource(char * &data) { data = new char[10]; }}.  The
 * reference is the caller's own variable, so after the call the caller
 * holds the buffer the callee made - and the caller is where the write
 * past its end happens.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c121-r443-reference-malloc} - the callee makes the buffer
 *       with {@code malloc}; the quiet half copies fewer bytes than the
 *       buffer holds.</li>
 *   <li>{@code c121-r443-reference-new} - the callee makes it with
 *       {@code new char[10]}, the corpus's own shape; the quiet half
 *       copies exactly as many bytes as the buffer holds.</li>
 *   <li>{@code c121-r443-reference-crossfile} - the callee sits in another
 *       translation unit, so the capacity has to cross the file boundary;
 *       the quiet half's callee hands back a LARGER buffer, so the copy
 *       fits.</li>
 * </ul>
 *
 * <p>Every reporting half pins the function the finding has to sit on: the
 * copy is in the CALLER, and the caller is the function that owns the
 * too-small buffer.</p>
 */
public final class R443MatrixCases {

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

    private R443MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
            + "extern void *malloc(unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The callee makes the buffer with malloc; the quiet twin
        //    copies fewer bytes than the buffer holds.
        out.add(cell("c121-r443-reference-malloc", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r443referencemalloc.cpp",
                        DECL
                        + "void r443_malloc_source(char * &data) {\n"
                        + "  data = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r443_writer(void) {\n"
                        + "  char * data = 0;\n"
                        + "  r443_malloc_source(data);\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"},
                },
                "r443_writer",
                new String[][] {
                    {"r443referencemallocquiet.cpp",
                        DECL
                        + "void r443_malloc_source(char * &data) {\n"
                        + "  data = (char *)malloc(10);\n"
                        + "}\n"
                        + "void r443_writer(void) {\n"
                        + "  char * data = 0;\n"
                        + "  r443_malloc_source(data);\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 5);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The callee makes the buffer with new[] - the corpus's own
        //    shape; the quiet twin copies exactly as many bytes as the
        //    buffer holds.
        out.add(cell("c121-r443-reference-new", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r443referencenew.cpp",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "void r443_new_source(char * &data) {\n"
                        + "  data = new char[10];\n"
                        + "}\n"
                        + "void r443_writer(void) {\n"
                        + "  char * data = 0;\n"
                        + "  r443_new_source(data);\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"},
                },
                "r443_writer",
                new String[][] {
                    {"r443referencenewquiet.cpp",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "void r443_new_source(char * &data) {\n"
                        + "  data = new char[10];\n"
                        + "}\n"
                        + "void r443_writer(void) {\n"
                        + "  char * data = 0;\n"
                        + "  r443_new_source(data);\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 10);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The callee sits in another translation unit; the quiet twin's
        //    callee hands back a LARGER buffer, so the copy fits.
        out.add(cell("c121-r443-reference-crossfile", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r443referencecrossfilecaller.cpp",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "void r443_cross_source(char * &data);\n"
                        + "void r443_writer(void) {\n"
                        + "  char * data = 0;\n"
                        + "  r443_cross_source(data);\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"},
                    {"r443referencecrossfilecallee.cpp",
                        "extern void *malloc(unsigned long n);\n"
                        + "void r443_cross_source(char * &data) {\n"
                        + "  data = (char *)malloc(10);\n"
                        + "}\n"},
                },
                "r443_writer",
                new String[][] {
                    {"r443referencecrossfilequietcaller.cpp",
                        "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "void r443_cross_source(char * &data);\n"
                        + "void r443_writer(void) {\n"
                        + "  char * data = 0;\n"
                        + "  r443_cross_source(data);\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"},
                    {"r443referencecrossfilequietcallee.cpp",
                        "extern void *malloc(unsigned long n);\n"
                        + "void r443_cross_source(char * &data) {\n"
                        + "  data = (char *)malloc(20);\n"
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
