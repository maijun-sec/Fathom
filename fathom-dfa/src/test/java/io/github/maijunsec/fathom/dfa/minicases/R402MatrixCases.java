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
 * R402: the capability matrix, eighty-eighth edition - the field read
 * asks about the VALUE, not about its base name.
 *
 * <p>The null set of a function is keyed by NAME, and the place model's
 * conclusions are folded into it - which is lossy, because the TAC gives
 * every load the base name {@code load}.  The field-read sink asked that
 * set about the aggregate it was looking at, so ONE null load made every
 * other load of the function look null.</p>
 *
 * <pre>
 *   void bad() {
 *       TwoIntsClass * data;
 *       TwoIntsClass * &amp;dataRef = data;   // a C++ REFERENCE binding
 *       data = NULL;
 *       {
 *           TwoIntsClass * data = dataRef;   // read THROUGH the reference
 *           if (data != NULL) {
 *               printIntLine(data-&gt;intOne);  // guarded
 *           }
 *       }
 *   }
 * </pre>
 *
 * <p>⇒ the guard covers the copy, but the sink asked about the LOAD that
 * the copy was read through - a different value that happens to share the
 * base name - and the good side reported a null dereference it does not
 * have.  The Juliet CWE-476 flow 33 families are that shape.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r402-field-read} - the C++ reference (the shape).</li>
 *   <li>{@code c476-r402-field-twin} - the same shape with a plain pointer
 *       to a pointer.  This one is the NARROWNESS guard: it was already
 *       right, and the fix must not touch it.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * program with one guard added.  The report half has a real defect - the
 * copy is dereferenced without a check - and the quiet half checks it
 * first, so the only defect left in the quiet program is none.</p>
 */
public final class R402MatrixCases {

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

    private R402MatrixCases() { }

    /** The struct the snippet reads a member of. */
    private static final String HEAD =
            "struct R402P { int a; int b; };\n"
            + "extern void r402_print(int v);\n";

    /** The C++ reference: the copy is read THROUGH the binding. */
    private static final String REFERENCE =
            "void r402_badPath(void) {\n"
            + "  R402P *data = 0;\n"
            + "  R402P *&dataRef = data;\n"
            + "  R402P *copy = dataRef;\n"
            + "%s"
            + "}\n";

    /** The plain pointer to a pointer: the same read, no reference. */
    private static final String PLAIN_POINTER =
            "void r402_badPath(void) {\n"
            + "  R402P *data = 0;\n"
            + "  R402P **slot = &data;\n"
            + "  R402P *copy = *slot;\n"
            + "%s"
            + "}\n";

    /** The unguarded read - the defect. */
    private static final String UNGUARDED =
            "  r402_print(copy->a);\n";

    /** The guarded read - the same program without the defect. */
    private static final String GUARDED =
            "  if (copy != 0) {\n"
            + "    r402_print(copy->a);\n"
            + "  }\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the C++ reference: the shape the round is about.
        out.add(cell("c476-r402-field-read", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r402ref.c", HEAD + String.format(REFERENCE, UNGUARDED)},
                },
                "r402_badPath",
                new String[][] {
                    {"r402ref.c", HEAD + String.format(REFERENCE, GUARDED)},
                },
                1, 0));

        // ── the plain pointer to a pointer: the narrowness guard.
        out.add(cell("c476-r402-field-twin", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r402ptr.c", HEAD + String.format(PLAIN_POINTER, UNGUARDED)},
                },
                "r402_badPath",
                new String[][] {
                    {"r402ptr.c", HEAD + String.format(PLAIN_POINTER, GUARDED)},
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
