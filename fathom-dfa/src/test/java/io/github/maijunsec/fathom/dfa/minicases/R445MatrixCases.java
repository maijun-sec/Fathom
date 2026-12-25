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
 * R445: the capability matrix, hundred-and-thirtieth edition - the size
 * table has to follow the CAST.
 *
 * <p>A cast does not make a new object.  In</p>
 *
 * <pre>
 *   char *data = (char *)malloc(10);
 * </pre>
 *
 * <p>the variable {@code data} names the same memory as the allocation, so
 * the buffer it points at holds the ten bytes the allocation made.  The
 * summary that reads buffer sizes used to stop at the cast: its tables are
 * keyed by the <em>bare name</em>, the cast's own name is not in them, and
 * the variable the cast defines therefore had no size.</p>
 *
 * <p>That matters exactly where the size has to travel BY NAME: the caller
 * hands the callee the ADDRESS of one of its pointers, and an address
 * carries a name and nothing else.</p>
 *
 * <pre>
 *   void sink(char **dataPtr) {            // the callee reads the inner
 *       char *data = *dataPtr;             // pointer out of the parameter
 *       memcpy(data, source, 11);          // and writes THROUGH it
 *   }
 *   void writer(void) {
 *       char *data = (char *)malloc(10);    // ten bytes - behind the cast
 *       sink(&amp;data);                    // the address of the pointer
 *   }
 * </pre>
 *
 * <p>The write lands one dereference BELOW the parameter's pointee (that is
 * R444's channel), and the capacity of the buffer it lands in is the one the
 * name table has to answer.  Without the cast the same program is reported;
 * with the cast it was silent, because the table stopped at the cast.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c122-r445-cast-in-the-name-table} - the corpus's own shape:
 *       the callee copies one byte more than the buffer holds; the quiet
 *       half copies exactly as many bytes as the buffer holds.</li>
 *   <li>{@code c122-r445-cast-int-elements} - the size is written in
 *       ELEMENTS: ten ints are forty bytes, and the comparison has to be
 *       made in bytes.</li>
 *   <li>{@code c122-r445-cast-crossfile} - the callee sits in another
 *       translation unit, so the statement has to cross the file boundary.</li>
 * </ul>
 *
 * <p>Every reporting half pins the function the finding has to sit on: the
 * copy is in the CALLEE, but the buffer that is too small belongs to the
 * CALLER, so the finding belongs to the caller.</p>
 */
public final class R445MatrixCases {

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

    private R445MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
            + "extern void *malloc(unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The corpus's own shape: the allocation is behind a cast, the
        //    callee copies one byte more than the buffer holds; the quiet
        //    twin copies exactly as many.
        out.add(cell("c122-r445-cast-in-the-name-table", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r445cast.c",
                        DECL
                        + "void r445_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"
                        + "void r445_writer(void) {\n"
                        + "  char *data = (char *)malloc(10);\n"
                        + "  r445_sink(&data);\n"
                        + "}\n"},
                },
                "r445_writer",
                new String[][] {
                    {"r445castquiet.c",
                        DECL
                        + "void r445_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 10);\n"
                        + "}\n"
                        + "void r445_writer(void) {\n"
                        + "  char *data = (char *)malloc(10);\n"
                        + "  r445_sink(&data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The size is written in ELEMENTS: ten ints are forty bytes, and
        //    the comparison has to be made in bytes.
        out.add(cell("c122-r445-cast-int-elements", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r445castint.c",
                        DECL
                        + "void r445_sink(int **dataPtr) {\n"
                        + "  int *data = *dataPtr;\n"
                        + "  int source[100];\n"
                        + "  memcpy(data, source, 44);\n"
                        + "}\n"
                        + "void r445_writer(void) {\n"
                        + "  int *data = (int *)malloc(10 * sizeof(int));\n"
                        + "  r445_sink(&data);\n"
                        + "}\n"},
                },
                "r445_writer",
                new String[][] {
                    {"r445castintquiet.c",
                        DECL
                        + "void r445_sink(int **dataPtr) {\n"
                        + "  int *data = *dataPtr;\n"
                        + "  int source[100];\n"
                        + "  memcpy(data, source, 40);\n"
                        + "}\n"
                        + "void r445_writer(void) {\n"
                        + "  int *data = (int *)malloc(10 * sizeof(int));\n"
                        + "  r445_sink(&data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The callee sits in another translation unit.
        out.add(cell("c122-r445-cast-crossfile", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r445castcaller.c",
                        DECL
                        + "void r445_sink(char **dataPtr);\n"
                        + "void r445_writer(void) {\n"
                        + "  char *data = (char *)malloc(10);\n"
                        + "  r445_sink(&data);\n"
                        + "}\n"},
                    {"r445castcallee.c",
                        DECL
                        + "void r445_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"},
                },
                "r445_writer",
                new String[][] {
                    {"r445castquietcaller.c",
                        DECL
                        + "void r445_sink(char **dataPtr);\n"
                        + "void r445_writer(void) {\n"
                        + "  char *data = (char *)malloc(10);\n"
                        + "  r445_sink(&data);\n"
                        + "}\n"},
                    {"r445castquietcallee.c",
                        DECL
                        + "void r445_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 5);\n"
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

    /**
     * The guard of the round: a shape that must stay SILENT.
     *
     * <p>The round teaches the name table to follow a cast, and a cast is
     * only worth following when the program says how big the buffer is.
     * Here the allocation's size is a VARIABLE: the program does not say
     * how many bytes the buffer holds, so the capacity is unknown and the
     * caller has to stay quiet.  A relaxation that reads "there is a cast,
     * so there is a bound" would report here - and the bound would be
     * invented.</p>
     *
     * <p>These cases are NOT cells: a cell has a reporting half and a
     * quiet half, and this one has only a quiet side.</p>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c122-r445-cast-without-a-known-size",
                "CWE-122", OutOfBoundsChecker.class)
                .expect(0)
                .file("r445castunknown.c",
                        DECL
                        + "void r445_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"
                        + "void r445_writer(unsigned long n) {\n"
                        + "  char *data = (char *)malloc(n);\n"
                        + "  r445_sink(&data);\n"
                        + "}\n")
                .build());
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
