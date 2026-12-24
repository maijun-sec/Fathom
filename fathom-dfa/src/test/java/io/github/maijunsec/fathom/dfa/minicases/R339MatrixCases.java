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
 * R339: the capability matrix, twenty-sixth edition - the pointer that
 * is advanced before it is released.
 *
 * <p>CWE-761 is "free a pointer that is not at the start of the
 * buffer".  The free side had a reader for it since R84: a variable
 * that is assigned the result of its own pointer arithmetic
 * ({@code p = p + k}) is an ADVANCED pointer, and releasing it is a
 * defect.</p>
 *
 * <p>R339: that reader looked up the producing instruction in a map
 * that was keyed by the BASE name of the variable.  The TAC builder
 * reuses ONE temporary name per kind of expression inside a function:
 * the pointer increment of a {@code for (; *p; p++)} loop is
 * {@code incdec_0} and the loop counter's increment is
 * {@code incdec_1} - two different variables that share the base name
 * {@code incdec}.  The map therefore held only the LAST of them, so a
 * function that increments the pointer AND a counter never recognised
 * the self-advance, and the Juliet CWE-761 flows 17 and 54 (whose bad
 * side increments the pointer in a for loop and frees it afterwards)
 * stayed silent.</p>
 *
 * <p>The fix is the SHARED reader
 * ({@code analyze/pointer/AddressOfResolver#producerMap}), which is
 * keyed by {@code TacVar.toString()} - the canonical SSA identity - and
 * which the taint side already reads that way.  Two readers of one
 * shape must not use two key spaces.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r339-loop-pointer-advance} - the pointer is
 *       advanced in a loop header and released afterwards;</li>
 *   <li>{@code c761-r339-offset-argument} - the release takes the
 *       offset expression directly ({@code free(p + 1)}); this shape
 *       already worked, and the cell guards it.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, and only the advance removed - the loop walks the buffer with
 * an index, or the release takes the pointer itself.</p>
 */
public final class R339MatrixCases {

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

    private R339MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /** The loop that advances the pointer. */
    private static final String ADVANCE_LOOP =
            "  for (; *p != '\\0'; p++) {\n"
            + "    /* walk the buffer */\n"
            + "  }\n";

    /** The twin of the loop above: it walks the buffer with an index. */
    private static final String INDEX_LOOP =
            "  for (int i = 0; i < 3; i++) {\n"
            + "    (void)p[i];\n"
            + "  }\n";

    /** An unrelated counter, so the function has a SECOND increment. */
    private static final String COUNTER_LOOP =
            "  for (int j = 0; j < 3; j++) {\n"
            + "    /* an unrelated counter */\n"
            + "  }\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The pointer is advanced in a loop header and released after
        // it.  The second loop makes the point of the round: the two
        // increments share the temporary name, and only the versioned
        // name tells them apart.
        out.add(cell("c761-r339-loop-pointer-advance", "CWE-761",
                FreeNonHeapChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  if (p == NULL) { return; }\n"
                + ADVANCE_LOOP
                + COUNTER_LOOP
                + "  free(p);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  if (p == NULL) { return; }\n"
                + INDEX_LOOP
                + COUNTER_LOOP
                + "  free(p);\n"
                + "}\n"),
                1, 0));

        // The release takes the offset expression directly.  This shape
        // already worked; the cell guards it against a regression.
        out.add(cell("c761-r339-offset-argument", "CWE-761",
                FreeNonHeapChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  if (p == NULL) { return; }\n"
                + "  free(p + 1);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  if (p == NULL) { return; }\n"
                + "  free(p);\n"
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
