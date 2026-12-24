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
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;

/**
 * R340: the capability matrix, twenty-seventh edition - the release
 * that is the same value as another release.
 *
 * <p>CWE-415 is "double free of memory".  The C shape - {@code free(p);
 * free(p);} - has been reported since the checker was written.  The C++
 * shape - {@code delete p; delete p;} - was not, and the reason was not
 * that the checker could not see the releases: it saw both of them.</p>
 *
 * <p><b>The position was the value.</b>  The TAC builder lowers
 * {@code delete p} to a {@code Free} instruction, and the instruction
 * is a record - so two releases of the same pointer are two records
 * that are EQUAL.  The DFA kept one state per instruction <em>value</em>
 * ({@code DfaFunctionState.states}), so the two positions shared ONE
 * state, and the checker that asks "which instruction am I at?" was
 * told the FIRST release every time.  The second release was never a
 * second release.</p>
 *
 * <p>The C shape escaped by accident: two {@code free(p)} calls differ
 * in their target ({@code call_3} against {@code call_4}), so they were
 * two values and two states.  The escape depended on the temporary
 * name the builder happened to give the call - the same kind of
 * accident R339 found on the release side.</p>
 *
 * <p>Two more things the round fixes, both of them about the C++
 * {@code new} expression, which the analysis did not know at all:</p>
 *
 * <ul>
 *   <li>the points-to engine did not know the {@code Alloc}
 *       instruction, so the object a {@code new} produced was never in
 *       the heap model and every {@code new}-ed pointer was unknown to
 *       the release side;</li>
 *   <li>the shared reader {@code MemoryOps.isAllocationSource} - "did
 *       this value come from an allocation?" - knew {@code malloc} and
 *       not {@code new}, so a {@code new} between two releases was not
 *       a new generation, and the second release of the FIRST block
 *       would have been reported as a double free.</li>
 * </ul>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r340-delete-same-pointer} - one pointer, released
 *       twice;</li>
 *   <li>{@code c415-r340-delete-copy-of-new} - one block, two names,
 *       released twice - the shape that needs the heap model.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, with the second generation or the second object put in.</p>
 */
public final class R340MatrixCases {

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
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount) { }

    private R340MatrixCases() { }

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // One pointer, released twice.  The quiet twin puts a second
        // generation between the two releases: the second release gives
        // back the SECOND block, and the first block is not released
        // twice.
        out.add(cell("c415-r340-delete-same-pointer", "CWE-415",
                DoubleFreeChecker.class,
                unit("mini.cpp",
                "void f(void) {\n"
                + "  long *data = new long;\n"
                + "  delete data;\n"
                + "  delete data;\n"
                + "}\n"),
                "f",
                unit("mini.cpp",
                "void f(void) {\n"
                + "  long *data = new long;\n"
                + "  delete data;\n"
                + "  data = new long;\n"
                + "  delete data;\n"
                + "}\n"),
                1, 0));

        // One block, two names, released twice.  The quiet twin hands
        // the copy a SECOND block, so the two releases give back two
        // different blocks.
        out.add(cell("c415-r340-delete-copy-of-new", "CWE-415",
                DoubleFreeChecker.class,
                unit("mini.cpp",
                "void f(void) {\n"
                + "  long *data = new long;\n"
                + "  long *copy = data;\n"
                + "  delete data;\n"
                + "  delete copy;\n"
                + "}\n"),
                "f",
                unit("mini.cpp",
                "void f(void) {\n"
                + "  long *data = new long;\n"
                + "  long *other = new long;\n"
                + "  long *copy = other;\n"
                + "  delete data;\n"
                + "  delete copy;\n"
                + "}\n"),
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
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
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
