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
 * R446: the capability matrix, hundred-and-thirty-first edition - the cell of
 * a LOCAL VARIABLE holds the variable's own value.
 *
 * <p>A C++ reference binding</p>
 *
 * <pre>
 *   int *data;
 *   int *&amp;dataRef = data;
 *   data = (int *)malloc(10);
 * </pre>
 *
 * <p>binds a second name to the storage of {@code data}.  The front end (R282)
 * lowers it as {@code dataRef_0 = &amp;data}, and every read of {@code dataRef}
 * as a load through {@code dataRef_0}.  That load reads the CELL of the
 * variable the reference is bound to - and the cell of a plain local variable
 * holds the variable's OWN value.</p>
 *
 * <p>The cell model (R617) collects only stores THROUGH a pointer, so the cell
 * of a local variable came out empty: the value that flows through the
 * reference was lost, the buffer it points at had no size, and the copy that
 * overflowed it went unreported.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c122-r446-reference-binding} - the corpus's own shape: the
 *       reference carries the buffer to the copy, and the copy writes more
 *       than the buffer holds.</li>
 *   <li>{@code c122-r446-reference-binding-last-assignment} - the variable is
 *       given a buffer TWICE.  The variable holds ONE value, so the LAST
 *       assignment is the one that counts: a reading that took the smallest
 *       of the two would report the quiet half, which is correct code.</li>
 *   <li>{@code c122-r446-reference-binding-shadow} - the corpus's shape with
 *       the inner declaration that SHADOWS the outer variable.  The inner
 *       declaration is a DIFFERENT variable that carries the same source
 *       name, so its value must not be read as the outer variable's.</li>
 * </ul>
 *
 * <p>Every reporting half pins the function the finding has to sit on: the
 * copy and the buffer are in the same function, so the finding belongs to
 * that function.</p>
 */
public final class R446MatrixCases {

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

    private R446MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
            + "extern void *malloc(unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The corpus's own shape: the reference carries the buffer to the
        //    copy, and the copy writes four times as many bytes as the
        //    buffer holds.
        out.add(cell("c122-r446-reference-binding", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r446ref.cpp",
                        DECL
                        + "void r446_ref(void) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  data = (int *)malloc(10);\n"
                        + "  {\n"
                        + "    int *p = dataRef;\n"
                        + "    int source[10] = {0};\n"
                        + "    memcpy(p, source, 10 * sizeof(int));\n"
                        + "  }\n"
                        + "}\n"},
                },
                "r446_ref",
                new String[][] {
                    {"r446refquiet.cpp",
                        DECL
                        + "void r446_ref(void) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  data = (int *)malloc(10 * sizeof(int));\n"
                        + "  {\n"
                        + "    int *p = dataRef;\n"
                        + "    int source[10] = {0};\n"
                        + "    memcpy(p, source, 10 * sizeof(int));\n"
                        + "  }\n"
                        + "}\n"},
                },
                1, 0));

        // ── The variable is given a buffer TWICE.  It holds ONE value, so
        //    the LAST assignment is the one that counts.  The quiet half is
        //    the same program with the two assignments swapped: the buffer
        //    that is live is the forty-byte one, and the copy fits.
        out.add(cell("c122-r446-reference-binding-last-assignment", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r446last.cpp",
                        DECL
                        + "void r446_last(void) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  data = (int *)malloc(10 * sizeof(int));\n"
                        + "  data = (int *)malloc(10);\n"
                        + "  {\n"
                        + "    int *p = dataRef;\n"
                        + "    int source[10] = {0};\n"
                        + "    memcpy(p, source, 10 * sizeof(int));\n"
                        + "  }\n"
                        + "}\n"},
                },
                "r446_last",
                new String[][] {
                    {"r446lastquiet.cpp",
                        DECL
                        + "void r446_last(void) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  data = (int *)malloc(10);\n"
                        + "  data = (int *)malloc(10 * sizeof(int));\n"
                        + "  {\n"
                        + "    int *p = dataRef;\n"
                        + "    int source[10] = {0};\n"
                        + "    memcpy(p, source, 10 * sizeof(int));\n"
                        + "  }\n"
                        + "}\n"},
                },
                1, 0));

        // ── The corpus's shape with the inner declaration that SHADOWS the
        //    outer variable.  The inner declaration is a DIFFERENT variable
        //    that carries the same source name, so its value must not be
        //    read as the outer variable's.
        out.add(cell("c122-r446-reference-binding-shadow", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r446shadow.cpp",
                        DECL
                        + "void r446_shadow(void) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  data = (int *)malloc(10);\n"
                        + "  {\n"
                        + "    int *data = dataRef;\n"
                        + "    {\n"
                        + "      int source[10] = {0};\n"
                        + "      memcpy(data, source, 10 * sizeof(int));\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"},
                },
                "r446_shadow",
                new String[][] {
                    {"r446shadowquiet.cpp",
                        DECL
                        + "void r446_shadow(void) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  data = (int *)malloc(10 * sizeof(int));\n"
                        + "  {\n"
                        + "    int *data = dataRef;\n"
                        + "    {\n"
                        + "      int source[10] = {0};\n"
                        + "      memcpy(data, source, 10 * sizeof(int));\n"
                        + "    }\n"
                        + "  }\n"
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
     * The guards of the round: shapes that must stay SILENT.
     *
     * <p>The round teaches the cell of a local variable to hold the variable's
     * own value, and that is only worth anything when the program says how
     * big the buffer is.  Here the allocation's size is a VARIABLE: the
     * program does not say how many bytes the buffer holds, so the capacity
     * is unknown and the copy has to stay quiet.  A relaxation that reads
     * "there is a reference, so there is a bound" would report here - and
     * the bound would be invented.</p>
     *
     * <p>The second guard is the same shape with the bound variable never
     * assigned at all: there is a reference, but the variable holds no
     * value that the program says anything about.</p>
     *
     * <p>These cases are NOT cells: a cell has a reporting half and a quiet
     * half, and these have only a quiet side.</p>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c122-r446-reference-binding-unknown-size",
                "CWE-122", OutOfBoundsChecker.class)
                .expect(0)
                .file("r446unknown.cpp",
                        DECL
                        + "void r446_unknown(unsigned long n) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  data = (int *)malloc(n);\n"
                        + "  {\n"
                        + "    int *p = dataRef;\n"
                        + "    int source[10] = {0};\n"
                        + "    memcpy(p, source, 10 * sizeof(int));\n"
                        + "  }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c122-r446-reference-binding-unassigned",
                "CWE-122", OutOfBoundsChecker.class)
                .expect(0)
                .file("r446unassigned.cpp",
                        DECL
                        + "void r446_unassigned(void) {\n"
                        + "  int *data;\n"
                        + "  int *&dataRef = data;\n"
                        + "  {\n"
                        + "    int source[10] = {0};\n"
                        + "    memcpy(dataRef, source, 10 * sizeof(int));\n"
                        + "  }\n"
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
