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
 * R356: the capability matrix, forty-third edition - the MOVEMENT travels
 * THROUGH a pointer-to-pointer.
 *
 * <p>The caller hands the ADDRESS of its pointer to a callee that takes
 * it as {@code char **}, and the callee writes through it: the caller's
 * pointer is moved, and the caller's release is then at an offset - the
 * CWE-761 defect, one indirection further down than the reference
 * parameter of R354.</p>
 *
 * <pre>
 *   void advance(char **data) { *data = *data + 1; }
 *   void bad() {
 *     char *d = (char *)malloc(10);
 *     advance(&d);
 *     free(d);
 *   }
 * </pre>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r356-address-move} - the callee moves the caller's
 *       pointer; the twin moves a <em>different</em> pointer, so the
 *       caller's own pointer keeps the value it had;</li>
 *   <li>{@code c761-r356-address-move-net} - and the twin of that one
 *       moves the pointer out and back again, so the NET movement is
 *       zero and the release is still at the start.</li>
 * </ul>
 */
public final class R356MatrixCases {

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

    private R356MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *p);\n";

    /** The callee that writes THROUGH the pointer it received. */
    private static final String ADVANCE =
            "static void r356_advance(char **data) {\n"
            + "  *data = *data + 1;\n"
            + "}\n";

    /** The twin: the callee moves the pointer out and back again. */
    private static final String ADVANCE_AND_BACK =
            "static void r356_advance(char **data) {\n"
            + "  *data = *data + 1;\n"
            + "  *data = *data - 1;\n"
            + "}\n";

    /** The caller: the address of its pointer goes to the callee. */
    private static final String CALLER =
            "void r356_caller() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  r356_advance(&data);\n"
            + "  free(data);\n"
            + "}\n";

    /** The twin: the callee moves a DIFFERENT pointer. */
    private static final String CALLER_OTHER =
            "void r356_caller() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  char *other = (char *)malloc(10);\n"
            + "  r356_advance(&other);\n"
            + "  free(data);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The callee moves the caller's pointer through the address.
        out.add(cell("c761-r356-address-move",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r356addr.cpp", DECL + ADVANCE + CALLER),
                unit("r356addrother.cpp", DECL + ADVANCE + CALLER_OTHER),
                1, 0));

        // And the twin that moves it out and back again.
        out.add(cell("c761-r356-address-move-net",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r356addr.cpp", DECL + ADVANCE + CALLER),
                unit("r356addrnet.cpp", DECL + ADVANCE_AND_BACK + CALLER),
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
