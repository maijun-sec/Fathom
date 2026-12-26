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
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;

/**
 * R452: the capability matrix, hundred-and-thirty-seventh edition - a bound
 * that is NOT THERE is "no bound", not a value to be unboxed.
 *
 * <p>The reader that answers "is this index inside the array?" computes the
 * bounds the path condition puts on the index.  A fact set bounds the index
 * from ONE side at a time: {@code data < 8} says nothing about the lower
 * end, {@code data >= 0} says nothing about the upper one.  When two such
 * fact sets meet, the missing end has to stay missing:</p>
 *
 * <pre>
 *   data &lt; 5   -&gt;  [ no lower , 4 ]
 *   data &lt; 8   -&gt;  [ no lower , 7 ]
 *   the two meet -&gt;  [ no lower , 4 ]
 * </pre>
 *
 * <p>The combination ran through a conditional expression over a boxed and
 * an unboxed number, so the missing end was UNBOXED - and unboxing a
 * missing bound throws instead of answering "no bound".  The throw did not
 * stay in the reader: the engine caught it, the whole function was dropped,
 * and the buffer error that was sitting on that function went with it.</p>
 *
 * <p>The cell carries the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r452-missing-bound} - a function whose path condition
 *       bounds the index from above twice; the access is not provably
 *       inside the array, so it is a buffer error, and the engine has to
 *       say so.</li>
 * </ul>
 *
 * <p>The guards pin the three things the fix must not break: the verdict of
 * a function that carries only ONE one-sided bound, the JOIN where the same
 * one-sided fact arrives on two paths, and the silence on a constant index
 * that fits.</p>
 */
public final class R452MatrixCases {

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

    private R452MatrixCases() { }

    /** The declarations every case of the round shares. */
    private static final String DECL =
            "extern int atoi(const char *s);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The shape: the path condition bounds the index from above
        //    twice, and the access is still not provably inside.
        out.add(cell("c119-r452-missing-bound", "CWE-119",
                BufferBoundsNarrowChecker.class,
                new String[][] {
                    {"r452missing.c",
                        DECL
                        + "void r452_missing_bound(void) {\n"
                        + "  int data = atoi(\"3\");\n"
                        + "  int buffer[10] = { 0 };\n"
                        + "  if (data < 5) {\n"
                        + "    if (data < 8) {\n"
                        + "      buffer[data] = 1;\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n"},
                },
                "r452_missing_bound",
                new String[][] {
                    {"r452bothends.c",
                        DECL
                        + "void r452_missing_bound_both_ends(void) {\n"
                        + "  int data = atoi(\"3\");\n"
                        + "  int buffer[10] = { 0 };\n"
                        + "  if (data >= 0) {\n"
                        + "    if (data < 8) {\n"
                        + "      buffer[data] = 1;\n"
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
     * The guards of the round: shapes whose verdict the fix must not change.
     *
     * <ul>
     *   <li>ONE one-sided bound - the reader's answer for it is the same
     *       before and after the fix, and the access is still a buffer
     *       error because nothing bounds the index from above;</li>
     *   <li>a JOIN where the SAME one-sided fact arrives on two paths -
     *       the reader combines the two fact sets of the join, and both
     *       of them lack the upper end (this is the path the corpus
     *       reaches, through {@code intersect});</li>
     *   <li>a CONSTANT index that fits - the reader is not asked, and the
     *       engine stays silent.</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c119-r452-single-bound",
                "CWE-119", BufferBoundsNarrowChecker.class)
                .expect(1)
                .file("r452single.c",
                        DECL
                        + "void r452_single_bound(void) {\n"
                        + "  int data = atoi(\"3\");\n"
                        + "  int buffer[10] = { 0 };\n"
                        + "  if (data >= 0) {\n"
                        + "    buffer[data] = 1;\n"
                        + "  }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c119-r452-join-one-sided",
                "CWE-119", BufferBoundsNarrowChecker.class)
                .expect(1)
                .file("r452join.c",
                        DECL
                        + "void r452_join_one_sided(void) {\n"
                        + "  int first = atoi(\"1\");\n"
                        + "  int second = atoi(\"2\");\n"
                        + "  int buffer[10] = { 0 };\n"
                        + "  if (first >= 0) {\n"
                        + "    if (second < 8) {\n"
                        + "      buffer[first] = 1;\n"
                        + "    }\n"
                        + "  }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c119-r452-constant-index",
                "CWE-119", BufferBoundsNarrowChecker.class)
                .expect(0)
                .file("r452constant.c",
                        DECL
                        + "void r452_constant_index(void) {\n"
                        + "  int buffer[10] = { 0 };\n"
                        + "  buffer[3] = 1;\n"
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
