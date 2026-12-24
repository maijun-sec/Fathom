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
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R403: the capability matrix, eighty-ninth edition - the name-keyed set
 * carries the checker's own facts and nothing else.
 *
 * <p>The place model concludes that a <em>value</em> is null, and its
 * conclusion used to be folded into the checker's name-keyed null set.
 * The fold is lossy, because the TAC gives every dereference the base
 * name {@code deref}: one null dereference made every other dereference
 * of the function look null.</p>
 *
 * <pre>
 *   void bad() {
 *       int x = 5;
 *       int *nullHolder = 0;
 *       int **slot = &nullHolder;
 *       int *q = &x;
 *       int *z = *slot;     // deref_0 : reads the slot of nullHolder -> NULL
 *       print(x);
 *       sink(*q);          // deref_1 : NOT null - but it shares the name
 *   }
 * </pre>
 *
 * <p>The call site asked the name-keyed set about the argument it was
 * handing over, the set said {@code deref} was null, and the good
 * pointer was reported as a null pointer.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r403-contamination} - the call site (the shape).</li>
 *   <li>{@code c476-r403-gep-base} - the element read through the null
 *       pointer.  This one is the GUARD: it was already right, and the
 *       fix must not lose it.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * program with one thing changed.  In the first cell the change is which
 * pointer is handed over - the null one (a real defect) or the good one.
 * In the second cell the change is the guard around the element read.</p>
 */
public final class R403MatrixCases {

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

    private R403MatrixCases() { }

    /** The declarations the snippet needs. */
    private static final String HEAD =
            "extern void r403_print(int v);\n"
            + "extern void r403_sink(int *p);\n"
            + "void r403_sink(int *p) { r403_print(*p); }\n";

    /**
     * The shape: a null pointer read out of a slot, and a good pointer.
     *
     * <p>The read is what the place model concludes about, and both
     * dereferences of the function share the base name {@code deref}.</p>
     */
    private static final String SHAPE =
            "void r403_badPath(void) {\n"
            + "  int x = 5;\n"
            + "  int *nullHolder = 0;\n"
            + "  int **slot = &nullHolder;\n"
            + "  int *q = &x;\n"
            + "  int *z = *slot;\n"
            + "  r403_print(x);\n"
            + "%s"
            + "}\n";

    /** The null pointer is handed over - a real defect. */
    private static final String HANDOVER_NULL =
            "  r403_sink(*z);\n";

    /** The good pointer is handed over - the same program, no defect. */
    private static final String HANDOVER_GOOD =
            "  r403_sink(*q);\n";

    /** The element read through the null pointer - a real defect. */
    private static final String ELEMENT_READ =
            "  int y = z[0];\n"
            + "  r403_print(y);\n";

    /** The same element read, behind a guard - no defect. */
    private static final String ELEMENT_READ_GUARDED =
            "  int y = 0;\n"
            + "  if (z != 0) {\n"
            + "    y = z[0];\n"
            + "  }\n"
            + "  r403_print(y);\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the call site: the shape the round is about.
        out.add(cell("c476-r403-contamination", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r403call.c", HEAD + String.format(SHAPE, HANDOVER_NULL)},
                },
                "r403_badPath",
                new String[][] {
                    {"r403call.c", HEAD + String.format(SHAPE, HANDOVER_GOOD)},
                },
                1, 0));

        // ── the element read: the guard.  It was already right.
        out.add(cell("c476-r403-gep-base", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r403gep.c", HEAD + String.format(SHAPE, ELEMENT_READ)},
                },
                "r403_badPath",
                new String[][] {
                    {"r403gep.c", HEAD + String.format(SHAPE, ELEMENT_READ_GUARDED)},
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
                    .function(c.reportFunction())
                    .memberCallName();
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount())
                    .memberCallName();
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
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
