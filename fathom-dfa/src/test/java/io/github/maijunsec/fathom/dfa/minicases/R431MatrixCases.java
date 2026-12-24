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
 * R431: the capability matrix, hundred-and-sixteenth edition - the CAPACITY
 * of a buffer that lives behind a file-scope pointer.
 *
 * <p>The reader of a capacity reads the body of ONE function, so a
 * destination that was allocated in ANOTHER function had no size where the
 * copy happens:</p>
 *
 * <pre>
 *   void writer(void) { char buf[10]; global = buf; }   // the size is HERE
 *   void sink(void)   { char *d = global;                // and read HERE
 *                       strcpy(d, source); }              // 11 bytes into 10
 * </pre>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r431-file-scope-capacity} - the plain shape: a
 *       {@code static} file-scope pointer and a copy without a size
 *       argument.</li>
 *   <li>{@code c119-r431-file-scope-capacity-external} - the same shape with
 *       EXTERNAL linkage: one object for the whole program.</li>
 *   <li>{@code c119-r431-file-scope-capacity-explicit} - the copy carries an
 *       EXPLICIT size, so the capacity travels for a copy that states its
 *       size as well.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how much room the destination
 * has.</p>
 */
public final class R431MatrixCases {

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

    private R431MatrixCases() { }

    /** The declarations the narrow cells share. */
    private static final String DECL_NARROW =
            "extern char *strcpy(char *d, const char *s);\n"
          + "extern unsigned long strlen(const char *s);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the plain shape: a STATIC file-scope pointer, and a copy that
        //    states no size at all - the size is the length of the source
        //    plus the terminator.
        out.add(cell("c119-r431-file-scope-capacity", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r431filescopecapacity.c",
                        DECL_NARROW
                        + "static char * r431_g_bad;\n"
                        + "static void r431_sink(void) {\n"
                        + "  char * data = r431_g_bad;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "void r431_writer(void) {\n"
                        + "  char buf[10];\n"
                        + "  r431_g_bad = buf;\n"
                        + "  r431_sink();\n"
                        + "}\n"},
                },
                "r431_sink",
                new String[][] {
                    {"r431filescopecapacityquiet.c",
                        DECL_NARROW
                        + "static char * r431_g_good;\n"
                        + "static void r431_sink(void) {\n"
                        + "  char * data = r431_g_good;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "void r431_writer(void) {\n"
                        + "  char buf[11];\n"
                        + "  r431_g_good = buf;\n"
                        + "  r431_sink();\n"
                        + "}\n"},
                },
                1, 0));

        // ── the same shape with EXTERNAL linkage: the pointer is one
        //    object for the whole program, not one per translation unit.
        out.add(cell("c119-r431-file-scope-capacity-external", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r431filescopeexternal.c",
                        DECL_NARROW
                        + "char * r431_g_ext;\n"
                        + "static void r431_sink(void) {\n"
                        + "  char * data = r431_g_ext;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "void r431_writer(void) {\n"
                        + "  char buf[10];\n"
                        + "  r431_g_ext = buf;\n"
                        + "  r431_sink();\n"
                        + "}\n"},
                },
                "r431_sink",
                new String[][] {
                    {"r431filescopeexternalquiet.c",
                        DECL_NARROW
                        + "char * r431_g_ext_good;\n"
                        + "static void r431_sink(void) {\n"
                        + "  char * data = r431_g_ext_good;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  strcpy(data, source);\n"
                        + "}\n"
                        + "void r431_writer(void) {\n"
                        + "  char buf[11];\n"
                        + "  r431_g_ext_good = buf;\n"
                        + "  r431_sink();\n"
                        + "}\n"},
                },
                1, 0));

        // ── the copy that states its size: the capacity travels for a copy
        //    that carries an EXPLICIT size as well.
        out.add(cell("c119-r431-file-scope-capacity-explicit", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r431filescopeexplicit.c",
                        DECL_NARROW
                        + "static char * r431_g_mem;\n"
                        + "static void r431_sink(void) {\n"
                        + "  char * data = r431_g_mem;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, strlen(source) + 1);\n"
                        + "}\n"
                        + "void r431_writer(void) {\n"
                        + "  char buf[10];\n"
                        + "  r431_g_mem = buf;\n"
                        + "  r431_sink();\n"
                        + "}\n"},
                },
                "r431_sink",
                new String[][] {
                    {"r431filescopeexplicitquiet.c",
                        DECL_NARROW
                        + "static char * r431_g_mem_good;\n"
                        + "static void r431_sink(void) {\n"
                        + "  char * data = r431_g_mem_good;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, strlen(source) + 1);\n"
                        + "}\n"
                        + "void r431_writer(void) {\n"
                        + "  char buf[11];\n"
                        + "  r431_g_mem_good = buf;\n"
                        + "  r431_sink();\n"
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
