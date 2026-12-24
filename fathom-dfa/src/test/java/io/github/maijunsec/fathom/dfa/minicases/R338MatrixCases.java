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
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;

/**
 * R338: the capability matrix, twenty-fifth edition - the array index
 * that is provably inside the array.
 *
 * <p>Three narrow rules ask the same question - "is this array index
 * inside the array?" - and each of them answered it with its own copy of
 * the machinery: "the index is a variable" (the buffer error rule),
 * "the index is not a constant of this block and no single comparison
 * guards it" (the read and write rules).  A correct program that bounds
 * its index was reported by all three.</p>
 *
 * <p>R338 gives the three rules ONE reader
 * ({@code analyze/dataflow/IndexBounds}) that answers the question from
 * the path condition and from the index's own value:</p>
 *
 * <ul>
 *   <li>the short-circuit {@code &&} - the front end lowers
 *       {@code data >= 0 && data < 10} into a phi, and the phi says which
 *       side was taken;</li>
 *   <li>the constant index - {@code data = 7;} in an earlier block is
 *       still the index's value at the access.</li>
 * </ul>
 *
 * <p>Four cells carry the round - one per rule, plus the constant index
 * beside the guarded one:</p>
 *
 * <ul>
 *   <li>{@code c125-r338-guard-upper-bound} - the read rule;</li>
 *   <li>{@code c125-r338-constant-index} - the read rule, the index's
 *       value instead of a guard;</li>
 *   <li>{@code c119-r338-guard-upper-bound} - the buffer error rule;</li>
 *   <li>{@code c787-r338-guard-upper-bound} - the write rule.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code,
 * and only the guard (or the constant) changed - the upper bound is
 * there, or it is not.</p>
 */
public final class R338MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on, or
     *                       null when the function does not matter
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     * @param reportVerdict  the verdict of the reporting shape, or null
     *                       to derive it from the count
     * @param quietVerdict   the verdict of the quiet shape, or null to
     *                       derive it from the count
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount,
                        MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) { }

    private R338MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int atoi(const char *s);\n";

    /** The read of an element, behind a guard. */
    private static final String READ = "    int value = buffer[data];\n"
            + "    (void)value;\n";

    /** The write of an element, behind a guard. */
    private static final String WRITE = "    buffer[data] = 1;\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The read rule: the guard has to bound the index from ABOVE.
        out.add(cell("c125-r338-guard-upper-bound", "CWE-125",
                OutOfBoundsReadNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + READ
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0 && data < 10) {\n"
                + READ
                + "  }\n"
                + "}\n"),
                2, 0, null, null));

        // The read rule: the index's own value, assigned in an earlier
        // block than the access.
        out.add(cell("c125-r338-constant-index", "CWE-125",
                OutOfBoundsReadNarrowChecker.class,
                unit("a.c",
                "void f(void) {\n"
                + "  int data = 20;\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + READ
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                "void f(void) {\n"
                + "  int data = 7;\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + READ
                + "  }\n"
                + "}\n"),
                2, 0, null, null));

        // The buffer error rule (the C pattern).
        out.add(cell("c119-r338-guard-upper-bound", "CWE-119",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + WRITE
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0 && data < 10) {\n"
                + WRITE
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // The write rule.
        out.add(cell("c787-r338-guard-upper-bound", "CWE-787",
                OutOfBoundsWriteNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0) {\n"
                + WRITE
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  int data = atoi(\"7\");\n"
                + "  int buffer[10] = { 0 };\n"
                + "  if (data >= 0 && data < 10) {\n"
                + WRITE
                + "  }\n"
                + "}\n"),
                2, 0, null, null));

        return out;
    }

    /**
     * The cells of the round, with the counts they have to have.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .verdict(c.reportVerdict() == null
                            ? derivedVerdict(c.reportCount(), true) : c.reportVerdict());
            if (c.reportFunction() != null) {
                report.function(c.reportFunction());
            }
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount())
                    .verdict(c.quietVerdict() == null
                            ? derivedVerdict(c.quietCount(), false) : c.quietVerdict());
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

    /**
     * The verdict a count implies when the cell does not say.
     */
    private static MiniCase.Verdict derivedVerdict(int count, boolean reporting) {
        if (reporting) {
            return count == 0 ? MiniCase.Verdict.KNOWN_GAP : MiniCase.Verdict.AS_EXPECTED;
        }
        return count > 0 ? MiniCase.Verdict.KNOWN_FALSE_POSITIVE : MiniCase.Verdict.AS_EXPECTED;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String reportFunction, String[] quietFiles,
                             int reportCount, int quietCount,
                             MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) {
        return new Cell(id, rule, checker, reportFiles, reportFunction, quietFiles,
                reportCount, quietCount, reportVerdict, quietVerdict);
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
