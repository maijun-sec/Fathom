/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R368: a guard that bounds the index has to be READ, even when the
 * front end lowers it into a merge.
 *
 * <pre>
 *   int *buffer = (int *)malloc(10 * sizeof(int));
 *   int data = read();
 *   if (data &gt;= 0 &amp;&amp; data &lt; 10) {
 *       buffer[data] = 1;
 *   }
 * </pre>
 *
 * <p>The front end lowers the short-circuit {@code &&} into a MERGE,
 * not into a comparison:</p>
 *
 * <pre>
 *   branch data_0 &gt;= 0 -&gt; rhs / skip
 *   rhs:  binop_1 = data_0 &lt; 10 ; bool_0 = binop_1 != 0 ; goto merge
 *   skip: goto merge
 *   merge: logic_0 = phi(bool_0@rhs, 0@skip)
 *          branch logic_0 -&gt; then / else
 * </pre>
 *
 * <p>A reader that only understands "the condition is a comparison"
 * sees no comparison at all on the {@code merge} branch, so the
 * constraint the programmer wrote on the RIGHT operand is lost - and
 * the access, which the program keeps in bounds, is reported as out
 * of bounds.  The Juliet "goodB2G" half of the CWE-121 / CWE-122 /
 * CWE-124 / CWE-126 / CWE-127 families is exactly that shape.</p>
 *
 * <p><b>The truth of the comparison depends on the edge.</b>  The
 * merge carries a CONSTANT on the edge the short circuit skips: 0 for
 * {@code &&}, 1 for {@code ||}.  That constant says which edge can
 * reach a branch that takes the merge as TRUE.  A reader that ignores
 * it either loses a real guard or claims one that does not hold - and
 * the second is a false NEGATIVE, which is the worse of the two.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c121-r368-short-circuit-guard} - the {@code &&} that
 *       bounds the index;</li>
 *   <li>{@code c121-r368-short-circuit-other-var} - the same
 *       {@code &&}, but the second conjunct bounds ANOTHER variable,
 *       so the index stays unbounded;</li>
 *   <li>{@code c121-r368-short-circuit-else-arm} - the {@code ||} in
 *       the ELSE arm, where the merge is FALSE and the right operand's
 *       comparison has to be flipped.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code with the one identifier that decides the verdict changed.</p>
 */
public final class R368MatrixCases {

    private R368MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern int r368_read(void);\n"
            + "extern void r368_touch(void);\n";

    /** The buffer the cells write into: ten ints. */
    private static final String BUFFER =
            "  int *buffer = (int *)malloc(10 * sizeof(int));\n"
            + "  int data = r368_read();\n";

    /** The access the cells make. */
    private static final String ACCESS = "    buffer[data] = 1;\n";

    /** The closing of the cells. */
    private static final String TAIL = "  free(buffer);\n";

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportSource   the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param quietSource    the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String reportSource, int reportCount,
                        String reportFunction, String quietSource,
                        int quietCount) { }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the `&&` that bounds the index ─────────────────────────────
        // The report half has the guard the Juliet BAD side has: the
        // index is only checked for negativity, so the access can go
        // past the end of the buffer.
        out.add(new Cell("c121-r368-short-circuit-guard",
                DECL
                + "void r368_guard(void) {\n"
                + BUFFER
                + "  if (data >= 0) {\n"
                + ACCESS
                + "  }\n"
                + TAIL
                + "}\n",
                2, "r368_guard",
                DECL
                + "void r368_guard(void) {\n"
                + BUFFER
                + "  if (data >= 0 && data < 10) {\n"
                + ACCESS
                + "  }\n"
                + TAIL
                + "}\n",
                0));

        // ── the same `&&`, but it bounds ANOTHER variable ─────────────
        // The second conjunct bounds `other`, not the index - so the
        // index is still unbounded and the access is still reported.
        // The twin changes ONE identifier.
        out.add(new Cell("c121-r368-short-circuit-other-var",
                DECL
                + "void r368_other(void) {\n"
                + BUFFER
                + "  int other = r368_read();\n"
                + "  if (data >= 0 && other < 10) {\n"
                + ACCESS
                + "  }\n"
                + TAIL
                + "}\n",
                2, "r368_other",
                DECL
                + "void r368_other(void) {\n"
                + BUFFER
                + "  int other = r368_read();\n"
                + "  if (data >= 0 && data < 10) {\n"
                + ACCESS
                + "  }\n"
                + TAIL
                + "}\n",
                0));

        // ── the `||` in the ELSE arm ──────────────────────────────────
        // Here the merge is FALSE, so the edge the short circuit
        // skipped cannot be the one that was taken, and the right
        // operand's comparison has to be FLIPPED: the else arm of
        // `data < 0 || data >= 10` is `data >= 0 && data < 10`.
        out.add(new Cell("c121-r368-short-circuit-else-arm",
                DECL
                + "void r368_else(void) {\n"
                + BUFFER
                + "  int other = r368_read();\n"
                + "  if (other < 0 || other >= 10) {\n"
                + "    r368_touch();\n"
                + "  } else {\n"
                + ACCESS
                + "  }\n"
                + TAIL
                + "}\n",
                2, "r368_else",
                DECL
                + "void r368_else(void) {\n"
                + BUFFER
                + "  if (data < 0 || data >= 10) {\n"
                + "    r368_touch();\n"
                + "  } else {\n"
                + ACCESS
                + "  }\n"
                + TAIL
                + "}\n",
                0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            out.add(MiniCase.builder(c.id() + "-report", "CWE-121",
                    OutOfBoundsChecker.class)
                    .expect(c.reportCount())
                    .message("ArrayIndex")
                    .function(c.reportFunction())
                    .source(c.reportSource())
                    .build());
            out.add(MiniCase.builder(c.id() + "-quiet", "CWE-121",
                    OutOfBoundsChecker.class)
                    .expect(c.quietCount())
                    .source(c.quietSource())
                    .build());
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
            out.add(MiniCase.builder(c.id() + "-report", "CWE-121",
                    OutOfBoundsChecker.class)
                    .expect(0)
                    .source(c.reportSource())
                    .build());
            out.add(MiniCase.builder(c.id() + "-quiet", "CWE-121",
                    OutOfBoundsChecker.class)
                    .expect(0)
                    .source(c.quietSource())
                    .build());
        }
        return out;
    }
}
