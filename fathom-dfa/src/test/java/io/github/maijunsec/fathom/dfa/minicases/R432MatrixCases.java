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
 * R432: the capability matrix, hundred-and-seventeenth edition - the
 * statement of a function about a formal parameter it HANDS ON.
 *
 * <p>The statement a callee makes about its own formal parameters stops at
 * the callee: a helper that forwards its parameter to another helper says
 * nothing about it, so the caller cannot tell that the buffer it hands
 * over is too small.</p>
 *
 * <pre>
 *   void writer(void)  { char buf[10]; mid(buf); }   // the buffer is HERE
 *   void mid(char *d)  { sink(d); }                   // and is forwarded HERE
 *   void sink(char *d) { strcpy(d, source); }         // 11 bytes into 10
 * </pre>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r432-formal-capacity} - the pointer travels through ONE
 *       helper.</li>
 *   <li>{@code c119-r432-formal-capacity-chain} - it travels through TWO
 *       helpers, so the chain has to be solved to its end.</li>
 *   <li>{@code c119-r432-formal-capacity-domains} - one helper, two call
 *       sites with two different buffers: the verdict is made per call
 *       site, so exactly one of them is a finding.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how much room the destination
 * has.</p>
 */
public final class R432MatrixCases {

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

    private R432MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern char *strcpy(char *d, const char *s);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── ONE helper between the owner and the copy.
        out.add(cell("c119-r432-formal-capacity", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r432formalcapacity.c",
                        DECL
                        + "static void r432_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "static void r432_mid(char * data) {\n"
                        + "  r432_sink(data);\n"
                        + "}\n"
                        + "void r432_writer(void) {\n"
                        + "  char buf[10];\n"
                        + "  r432_mid(buf);\n"
                        + "}\n"},
                },
                "r432_writer",
                new String[][] {
                    {"r432formalcapacityquiet.c",
                        DECL
                        + "static void r432_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "static void r432_mid(char * data) {\n"
                        + "  r432_sink(data);\n"
                        + "}\n"
                        + "void r432_writer(void) {\n"
                        + "  char buf[11];\n"
                        + "  r432_mid(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── TWO helpers between the owner and the copy: the chain has to
        //    be solved to its end, or the second hop is silent.
        out.add(cell("c119-r432-formal-capacity-chain", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r432formalcapacitychain.c",
                        DECL
                        + "static void r432_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "static void r432_mid2(char * data) {\n"
                        + "  r432_sink(data);\n"
                        + "}\n"
                        + "static void r432_mid1(char * data) {\n"
                        + "  r432_mid2(data);\n"
                        + "}\n"
                        + "void r432_writer(void) {\n"
                        + "  char buf[10];\n"
                        + "  r432_mid1(buf);\n"
                        + "}\n"},
                },
                "r432_writer",
                new String[][] {
                    {"r432formalcapacitychainquiet.c",
                        DECL
                        + "static void r432_sink(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "static void r432_mid2(char * data) {\n"
                        + "  r432_sink(data);\n"
                        + "}\n"
                        + "static void r432_mid1(char * data) {\n"
                        + "  r432_mid2(data);\n"
                        + "}\n"
                        + "void r432_writer(void) {\n"
                        + "  char buf[11];\n"
                        + "  r432_mid1(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── ONE helper, TWO call sites, TWO different buffers: the
        //    verdict is made per call site, so exactly one of them is a
        //    finding - and it is the one whose buffer is too small.
        out.add(cell("c119-r432-formal-capacity-domains", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r432formalcapacitydomains.c",
                        DECL
                        + "static void r432_shared(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "void r432_writer(void) {\n"
                        + "  char bad[10];\n"
                        + "  char good[11];\n"
                        + "  r432_shared(bad);\n"
                        + "  r432_shared(good);\n"
                        + "}\n"},
                },
                "r432_writer",
                new String[][] {
                    {"r432formalcapacitydomainsquiet.c",
                        DECL
                        + "static void r432_shared(char * data) {\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "void r432_writer(void) {\n"
                        + "  char first[11];\n"
                        + "  char second[11];\n"
                        + "  r432_shared(first);\n"
                        + "  r432_shared(second);\n"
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
