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
 * R354: the capability matrix, forty-first edition - the pointer the
 * CALLEE moved through a reference parameter.
 *
 * <p>A C++ reference parameter <em>is</em> the caller's variable, so a
 * movement of it is a movement of the caller's pointer - and the caller's
 * release is then at an offset of its buffer.</p>
 *
 * <pre>
 *   void advance(char *&amp;d) { d = d + 1; }                // moves the caller's pointer
 *   void bad() { char *d = (char *)malloc(10); advance(d); free(d); }
 * </pre>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r354-reference-move} - the movement reaches the caller
 *       through the reference parameter;</li>
 *   <li>{@code c761-r354-reference-move-net} - and it is the <em>net</em>
 *       movement that counts: a parameter that was moved out and back
 *       leaves the caller's pointer at the start of its buffer, so the
 *       release is legal.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the callee holds
 * the pointer BY VALUE (so it moves a copy), or it moves the pointer out
 * and back again (so the net movement is zero).</p>
 */
public final class R354MatrixCases {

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

    private R354MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *p);\n";

    /** The callee holds the caller's pointer BY REFERENCE and moves it. */
    private static final String MOVE_BY_REFERENCE =
            "static void r354_advance(char *&data) {\n"
            + "  data = data + 1;\n"
            + "}\n";

    /** The twin: the callee holds a COPY, so the caller's pointer stays. */
    private static final String MOVE_BY_VALUE =
            "static void r354_advance(char *data) {\n"
            + "  data = data + 1;\n"
            + "}\n";

    /** The callee moves the pointer out and back: the net movement is zero. */
    private static final String MOVE_OUT_AND_BACK =
            "static void r354_advance(char *&data) {\n"
            + "  data = data + 1;\n"
            + "  data = data - 1;\n"
            + "}\n";

    /** The caller: the block is released after the callee moved the pointer. */
    private static final String CALLER =
            "void r354_caller() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  r354_advance(data);\n"
            + "  free(data);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The movement reaches the caller through the reference parameter.
        out.add(cell("c761-r354-reference-move",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r354move.cpp", DECL + MOVE_BY_REFERENCE + CALLER),
                unit("r354copy.cpp", DECL + MOVE_BY_VALUE + CALLER),
                1, 0));

        // The NET movement is what counts: out and back is the start again.
        out.add(cell("c761-r354-reference-move-net",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r354netplus.cpp", DECL + MOVE_BY_REFERENCE + CALLER),
                unit("r354netzero.cpp", DECL + MOVE_OUT_AND_BACK + CALLER),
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
