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
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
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
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R352: the capability matrix, thirty-ninth edition - the NET offset of a
 * released pointer.
 *
 * <p>CWE-761 asks "is this pointer at the <em>start</em> of its buffer?".
 * The rule used to answer "was this pointer advanced?", and a pointer that
 * was advanced and then moved back is at the start again - so releasing it
 * is legal and the engine reported it anyway.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r352-net-offset} - the pointer is advanced and moved
 *       back; the release is legal;</li>
 *   <li>{@code c761-r352-net-offset-loop} - the pointer is advanced inside a
 *       loop, so how far it moved is not a number; the release is a
 *       defect, and the twin walks the buffer with an index instead;</li>
 *   <li>{@code c761-r352-net-offset-copy} - the advance happens on a COPY
 *       of the pointer, and the copy carries the offset.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the pointer ends
 * at the start of the buffer instead of at an offset.</p>
 */
public final class R352MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id           the cell's name
     * @param rule         the rule the cell belongs to
     * @param checker      the checker that has to judge the shape
     * @param reportFiles  the translation units of the reporting shape
     * @param quietFiles   the translation units of the quiet shape
     * @param reportCount  how many findings the reporting shape has
     * @param quietCount   how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles,
                        String[] quietFiles,
                        int reportCount, int quietCount) { }

    private R352MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *p);\n";

    /**
     * The pointer is advanced and then moved back: the release gives the
     * buffer back at its start, so it is legal.
     */
    private static final String NET_ZERO =
            "void r352_net_zero() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  data = data + 1;\n"
            + "  data = data - 1;\n"
            + "  free(data);\n"
            + "}\n";

    /** The same, with the move back missing: the release is at an offset. */
    private static final String NET_PLUS =
            "void r352_net_plus() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  data = data + 1;\n"
            + "  free(data);\n"
            + "}\n";

    /**
     * The pointer is advanced inside a loop: how far it moved depends on
     * how often the loop ran, so the offset is not a number.
     */
    private static final String LOOP_POINTER =
            "void r352_loop_pointer() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  for (; *data != '\\0'; data++) {\n"
            + "  }\n"
            + "  free(data);\n"
            + "}\n";

    /** The twin: the loop walks the buffer with an index, and the pointer
     *  itself never moves. */
    private static final String LOOP_INDEX =
            "void r352_loop_index() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  for (int i = 0; i < 10; i++) {\n"
            + "    if (data[i] == 'x') {\n"
            + "      break;\n"
            + "    }\n"
            + "  }\n"
            + "  free(data);\n"
            + "}\n";

    /** The advance happens on a COPY of the pointer. */
    private static final String COPY_PLUS =
            "void r352_copy_plus() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  char *q = data;\n"
            + "  q = q + 1;\n"
            + "  free(q);\n"
            + "}\n";

    /** The same copy, moved back before the release. */
    private static final String COPY_NET_ZERO =
            "void r352_copy_net_zero() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  char *q = data;\n"
            + "  q = q + 1;\n"
            + "  q = q - 1;\n"
            + "  free(q);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The pointer is advanced and moved back.
        out.add(cell("c761-r352-net-offset",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r352netplus.cpp", DECL + NET_PLUS),
                unit("r352netzero.cpp", DECL + NET_ZERO),
                1, 0));

        // The advance is in a loop: the offset is not a number, and the
        // release stays a defect.  The twin walks the buffer with an
        // index, so the pointer never moves.
        out.add(cell("c761-r352-net-offset-loop",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r352looppointer.cpp", DECL + LOOP_POINTER),
                unit("r352loopindex.cpp", DECL + LOOP_INDEX),
                1, 0));

        // The advance happens on a copy of the pointer.
        out.add(cell("c761-r352-net-offset-copy",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r352copyplus.cpp", DECL + COPY_PLUS),
                unit("r352copyzero.cpp", DECL + COPY_NET_ZERO),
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
                    .expect(c.reportCount());
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * Every cell, with the count it would have to have set to zero.
     *
     * <p>The measurement probe runs these and prints what the engine
     * actually produces, so the numbers in {@link #all()} are measured
     * rather than guessed.</p>
     */
    public static List<MiniCase> probeCases() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String[] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, quietFiles,
                reportCount, quietCount);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
     */
    private static String[] unit(String... parts) {
        return parts;
    }

    /** Splits the flat list into the name/source pairs the builder takes. */
    private static String[][] filesOf(String[] flat) {
        String[][] out = new String[flat.length / 2][];
        for (int i = 0; i < out.length; i++) {
            out[i] = new String[] {flat[2 * i], flat[2 * i + 1]};
        }
        return out;
    }
}
