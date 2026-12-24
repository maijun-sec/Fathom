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
 * R404: the capability matrix, ninetieth edition - a function that the
 * store dropped is a defect nobody reported.
 *
 * <p>The global store merged two functions when their BODIES were equal.
 * Two classes may define the same method with the same body, and those are
 * two different functions; merging them made both of them invisible, and
 * the defect inside them invisible with it.</p>
 *
 * <pre>
 *   // file one
 *   class R404A { public: void action(int *p) { print(*p); } };
 *   void bad() {
 *       R404A *x = new R404A();
 *       int *d = 0;
 *       x-&gt;action(d);          // a null pointer handed to a method that
 *   }                           // dereferences it
 *
 *   // file two - the SAME body, another class
 *   class R404B { public: void action(int *p) { print(*p); } };
 * </pre>
 *
 * <p>With the two files in one store, the second registration took over
 * the first one's id, and the id no longer named the file the lookup
 * computed it from - so neither copy of the method was reachable, the
 * summary of "what does the callee do with its parameter" was empty, and
 * the call that hands over a null pointer was never judged.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r404-twin-body} - the shape (the two classes).</li>
 *   <li>{@code c476-r404-single-class} - the NARROWNESS guard: one class
 *       only, which was already right and must stay right.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * program with a guard around the call.</p>
 */
public final class R404MatrixCases {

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

    private R404MatrixCases() { }

    /** The class whose method the caller reaches. */
    private static final String CLASS_A =
            "extern void r404_print(int v);\n"
            + "class R404A {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    r404_print(*p);\n"
            + "  }\n"
            + "};\n";

    /** Another class with the SAME method body - the twin. */
    private static final String CLASS_B =
            "extern void r404_print(int v);\n"
            + "class R404B {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    r404_print(*p);\n"
            + "  }\n"
            + "};\n";

    /** The caller: it hands a null pointer to the method. */
    private static final String CALLER =
            "extern void r404_print(int v);\n"
            + "class R404A {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "void r404_badPath(void) {\n"
            + "  R404A *x = new R404A();\n"
            + "  int *d = 0;\n"
            + "%s"
            + "}\n";

    /** The unguarded call - the defect. */
    private static final String CALL =
            "  x->action(d);\n";

    /** The guarded call - the same program without the defect. */
    private static final String CALL_GUARDED =
            "  if (d != 0) {\n"
            + "    x->action(d);\n"
            + "  }\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: two classes with the same method body.
        out.add(cell("c476-r404-twin-body", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r404a.c", CLASS_A + String.format(CALLER, CALL)},
                    {"r404b.c", CLASS_B},
                },
                "r404_badPath",
                new String[][] {
                    {"r404a.c", CLASS_A + String.format(CALLER, CALL_GUARDED)},
                    {"r404b.c", CLASS_B},
                },
                1, 0));

        // ── the narrowness guard: one class only.
        out.add(cell("c476-r404-single-class", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r404only.c", CLASS_A + String.format(CALLER, CALL)},
                },
                "r404_badPath",
                new String[][] {
                    {"r404only.c", CLASS_A + String.format(CALLER, CALL_GUARDED)},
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
