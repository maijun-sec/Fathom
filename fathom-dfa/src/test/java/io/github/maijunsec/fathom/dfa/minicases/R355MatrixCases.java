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
 * R355: the capability matrix, forty-second edition - the MOVEMENT travels
 * a chain of reference parameters.
 *
 * <p>A middle function that hands its OWN reference parameter on does not
 * move it itself - but the function it handed the parameter to moves it,
 * and that movement is the middle function's movement as well.  The
 * movements therefore form a fixed point, exactly like the allocation
 * kinds do (R353).</p>
 *
 * <pre>
 *   void source(char *&amp;d) { d = d + 1; }
 *   void middle(char *&amp;d) { source(d); }        // passes its parameter on
 *   void bad() { char *d = (char *)malloc(10); middle(d); free(d); }
 * </pre>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r355-reference-chain-two-hops} - the movement travels
 *       through two reference parameters;</li>
 *   <li>{@code c761-r355-reference-chain-three-hops} - and through three,
 *       which is the shape the fixed point has to reach.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the middle
 * function hands a <em>local</em> on instead of its own reference
 * parameter, so the movement stops there and the caller's pointer keeps
 * the value it had.</p>
 */
public final class R355MatrixCases {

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

    private R355MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *p);\n";

    /** The function that moves the pointer through its reference parameter. */
    private static final String SOURCE =
            "static void r355_source(char *&data) {\n"
            + "  data = data + 1;\n"
            + "}\n";

    /** The middle function that hands its own reference parameter on. */
    private static final String MIDDLE_Passes_ON =
            "static void r355_middle(char *&data) {\n"
            + "  r355_source(data);\n"
            + "}\n";

    /** The twin: the middle function hands a LOCAL on - it stops there. */
    private static final String MIDDLE_Passes_LOCAL =
            "static void r355_middle(char *&data) {\n"
            + "  char *local = 0;\n"
            + "  r355_source(local);\n"
            + "}\n";

    /** The caller: the block is released at an offset. */
    private static final String CALLER =
            "void r355_caller() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  r355_middle(data);\n"
            + "  free(data);\n"
            + "}\n";

    /** The first middle function of the three-hop chain. */
    private static final String MIDDLE_ONE =
            "static void r355_middle_one(char *&data) {\n"
            + "  r355_source(data);\n"
            + "}\n";

    /** The second middle function of the three-hop chain. */
    private static final String MIDDLE_TWO_Passes_ON =
            "static void r355_middle_two(char *&data) {\n"
            + "  r355_middle_one(data);\n"
            + "}\n";

    /** The quiet twin of the three-hop chain. */
    private static final String MIDDLE_TWO_Passes_LOCAL =
            "static void r355_middle_two(char *&data) {\n"
            + "  char *local = 0;\n"
            + "  r355_middle_one(local);\n"
            + "}\n";

    /** The caller of the three-hop chain. */
    private static final String CALLER_THREE =
            "void r355_caller_three() {\n"
            + "  char *data = (char *)malloc(10);\n"
            + "  r355_middle_two(data);\n"
            + "  free(data);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The movement travels two reference parameters.
        out.add(cell("c761-r355-reference-chain-two-hops",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r355two.cpp", DECL + SOURCE + MIDDLE_Passes_ON + CALLER),
                unit("r355twolocal.cpp", DECL + SOURCE + MIDDLE_Passes_LOCAL + CALLER),
                1, 0));

        // And through three: the fixed point has to reach the caller.
        out.add(cell("c761-r355-reference-chain-three-hops",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r355three.cpp", DECL + SOURCE + MIDDLE_ONE
                     + MIDDLE_TWO_Passes_ON + CALLER_THREE),
                unit("r355threelocal.cpp", DECL + SOURCE + MIDDLE_ONE
                     + MIDDLE_TWO_Passes_LOCAL + CALLER_THREE),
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
