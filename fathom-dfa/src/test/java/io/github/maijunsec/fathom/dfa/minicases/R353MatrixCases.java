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
 * R353: the capability matrix, fortieth edition - the write-back through a
 * reference parameter that is PASSED ON.
 *
 * <p>A C++ reference parameter <em>is</em> the caller's variable, so a
 * write into it reaches the caller.  When the caller hands its own
 * reference parameter to a callee's reference parameter, the write has to
 * travel <em>that</em> chain as well - and it used to stop at the first
 * hop: the middle function never wrote its own parameter, so it had no
 * write to hand on, and the caller's caller never learned what the block
 * really was.</p>
 *
 * <pre>
 *   source(char *&amp;d) { d = (char *)calloc(100, 1); }  // writes through
 *   middle(char *&amp;d) { source(d); }                  // PASSES IT ON
 *   bad() { char *d = 0; middle(d); delete[] d; }       // calloc + delete[]
 * </pre>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c762-r353-reference-two-hops} - the write travels through
 *       two reference parameters;</li>
 *   <li>{@code c762-r353-reference-three-hops} - and through three, which
 *       is the shape the fixed point has to reach.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the middle
 * function hands a <em>local</em> on instead of its own reference
 * parameter, so the write stops there and the caller's variable keeps
 * the value it had.</p>
 */
public final class R353MatrixCases {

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

    private R353MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *calloc(unsigned long n, unsigned long s);\n";

    /** The function that writes through its reference parameter. */
    private static final String SOURCE =
            "static void r353_source(char * &data) {\n"
            + "  data = (char *)calloc(100, 1);\n"
            + "}\n";

    /** The middle function that hands its own reference parameter on. */
    private static final String MIDDLE_Passes_ON =
            "static void r353_middle(char * &data) {\n"
            + "  r353_source(data);\n"
            + "}\n";

    /** The middle function that hands a LOCAL on - the write stops. */
    private static final String MIDDLE_Passes_LOCAL =
            "static void r353_middle(char * &data) {\n"
            + "  char *local = 0;\n"
            + "  r353_source(local);\n"
            + "}\n";

    /** The caller: the block is released with the wrong form. */
    private static final String CALLER =
            "void r353_caller() {\n"
            + "  char *data = 0;\n"
            + "  r353_middle(data);\n"
            + "  delete [] data;\n"
            + "}\n";

    /** The second middle function of the three-hop chain. */
    private static final String MIDDLE_TWO_Passes_ON =
            "static void r353_middle_two(char * &data) {\n"
            + "  r353_middle_one(data);\n"
            + "}\n";

    /** The second middle function of the three-hop chain, quiet twin. */
    private static final String MIDDLE_TWO_Passes_LOCAL =
            "static void r353_middle_two(char * &data) {\n"
            + "  char *local = 0;\n"
            + "  r353_middle_one(local);\n"
            + "}\n";

    /** The first middle function of the three-hop chain. */
    private static final String MIDDLE_ONE =
            "static void r353_middle_one(char * &data) {\n"
            + "  r353_source(data);\n"
            + "}\n";

    /** The caller of the three-hop chain. */
    private static final String CALLER_THREE =
            "void r353_caller_three() {\n"
            + "  char *data = 0;\n"
            + "  r353_middle_two(data);\n"
            + "  delete [] data;\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The write travels through two reference parameters.
        out.add(cell("c762-r353-reference-two-hops",
                "CWE-762", FreeNonHeapChecker.class,
                unit("r353two.cpp", DECL + SOURCE + MIDDLE_Passes_ON + CALLER),
                unit("r353twolocal.cpp", DECL + SOURCE + MIDDLE_Passes_LOCAL + CALLER),
                1, 0));

        // And through three: the fixed point has to reach the caller.
        out.add(cell("c762-r353-reference-three-hops",
                "CWE-762", FreeNonHeapChecker.class,
                unit("r353three.cpp", DECL + SOURCE + MIDDLE_ONE
                     + MIDDLE_TWO_Passes_ON + CALLER_THREE),
                unit("r353threelocal.cpp", DECL + SOURCE + MIDDLE_ONE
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
