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
 * R407: the capability matrix, ninety-third edition - two methods of the
 * same name in ONE file are two functions.
 *
 * <p>The store names a definition by its file and its leaf name.  Two
 * classes in one file may define a method of the SAME name, and those are
 * two different functions - but with one id for both, the second
 * registration replaced the first: the store held one of the two, and
 * the defect inside the other one was never reported.</p>
 *
 * <pre>
 *   class R407A { public: void action(int *p) { if (p != 0) { print(*p); } } };
 *   class R407B { public: void action(int *p) { print(*p); } };
 *
 *   void r407_badPath(void) {
 *       R407B *b = new R407B();
 *       int *d = 0;
 *       b-&gt;action(d);          // R407B::action does NOT check the pointer
 *   }
 * </pre>
 *
 * <p>The store kept {@code R407A::action} - the one that DOES check -
 * because it was registered first, and dropped {@code R407B::action}.  So
 * the summary of "what does the callee do with its parameter" had no
 * entry for {@code action} at all, and the call that hands a null pointer
 * to the method that does NOT check was never judged.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r407-same-file} - the shape (two classes, one file).</li>
 *   <li>{@code c476-r407-out-of-line} - the same shape with the method
 *       defined out of line, where the class is in the qualified name
 *       and not in the enclosing-class field.</li>
 *   <li>{@code c476-r407-single-class} - the NARROWNESS guard: one class
 *       only, which was already right and must stay right.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * two classes with the same method name, and the receiver holding the
 * other one.</p>
 */
public final class R407MatrixCases {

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

    private R407MatrixCases() { }

    /** The class whose method CHECKS the pointer. */
    private static final String CLASS_A =
            "class R407A {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    if (p != 0) {\n"
            + "      r407_print(*p);\n"
            + "    }\n"
            + "  }\n"
            + "};\n";

    /** Another class with the SAME method name - it does NOT check. */
    private static final String CLASS_B =
            "class R407B {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    r407_print(*p);\n"
            + "  }\n"
            + "};\n";

    /** The caller that reaches the class that does NOT check. */
    private static final String CALLER_BAD =
            "void r407_badPath(void) {\n"
            + "  R407B *b = new R407B();\n"
            + "  int *d = 0;\n"
            + "  b->action(d);\n"
            + "}\n";

    /** The caller that reaches the class that DOES check. */
    private static final String CALLER_GOOD =
            "void r407_goodPath(void) {\n"
            + "  R407A *b = new R407A();\n"
            + "  int *d = 0;\n"
            + "  b->action(d);\n"
            + "}\n";

    /** The caller of the single class - the narrowness guard. */
    private static final String CALLER_ONLY =
            "void r407_badPath(void) {\n"
            + "  R407B *b = new R407B();\n"
            + "  int *d = 0;\n"
            + "%s"
            + "}\n";

    /** The unguarded call - the defect. */
    private static final String CALL =
            "  b->action(d);\n";

    /** The guarded call - the same program without the defect. */
    private static final String CALL_GUARDED =
            "  if (d != 0) {\n"
            + "    b->action(d);\n"
            + "  }\n";

    /** The head of every program of the round. */
    private static final String HEAD = "extern void r407_print(int v);\n";

    /**
     * The same shape, written the way the Juliet corpus writes it: the
     * method is defined OUT of line, so the class is in the qualified
     * name and not in the enclosing-class field.
     */
    private static final String CLASS_C =
            "class R407C {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "\n"
            + "void R407C::action(int *p) {\n"
            + "  if (p != 0) {\n"
            + "    r407_print(*p);\n"
            + "  }\n"
            + "}\n";

    /** Another class with the SAME method name - it does NOT check. */
    private static final String CLASS_D =
            "class R407D {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "\n"
            + "void R407D::action(int *p) {\n"
            + "  r407_print(*p);\n"
            + "}\n";

    /** The caller that reaches the class that does NOT check. */
    private static final String CALLER_OUT_BAD =
            "void r407_badPath(void) {\n"
            + "  R407D *b = new R407D();\n"
            + "  int *d = 0;\n"
            + "  b->action(d);\n"
            + "}\n";

    /** The caller that reaches the class that DOES check. */
    private static final String CALLER_OUT_GOOD =
            "void r407_goodPath(void) {\n"
            + "  R407C *b = new R407C();\n"
            + "  int *d = 0;\n"
            + "  b->action(d);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: two classes with the same method name in ONE file.
        out.add(cell("c476-r407-same-file", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r407one.c", HEAD + CLASS_A + CLASS_B + CALLER_BAD},
                },
                "r407_badPath",
                new String[][] {
                    {"r407one.c", HEAD + CLASS_A + CLASS_B + CALLER_GOOD},
                },
                1, 0));

        // ── the narrowness guard: one class only.
        out.add(cell("c476-r407-single-class", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r407only.c", HEAD + CLASS_B
                     + String.format(CALLER_ONLY, CALL)},
                },
                "r407_badPath",
                new String[][] {
                    {"r407only.c", HEAD + CLASS_B
                     + String.format(CALLER_ONLY, CALL_GUARDED)},
                },
                1, 0));

        // ── the same shape with the method defined OUT of line: the
        //    class is then in the qualified name, not in the
        //    enclosing-class field, and both shapes have to be told
        //    apart.
        out.add(cell("c476-r407-out-of-line", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r407out.cpp", HEAD + CLASS_C + CLASS_D + CALLER_OUT_BAD},
                },
                "r407_badPath",
                new String[][] {
                    {"r407out.cpp", HEAD + CLASS_C + CLASS_D + CALLER_OUT_GOOD},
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
