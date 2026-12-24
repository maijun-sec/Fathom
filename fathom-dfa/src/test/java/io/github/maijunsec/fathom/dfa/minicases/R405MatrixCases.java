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
 * R405: the capability matrix, ninety-first edition - the class-qualified
 * index did not know the class.
 *
 * <p>A call through a member names the METHOD, not the class.  Every
 * override of a method shares the name, so the name alone cannot say which
 * definition runs; the class of the RECEIVER says it.  That is the whole
 * point of the class-qualified index: it answers "which definition owns
 * {@code Class::method}".</p>
 *
 * <p>The index was keyed by the function's QUALIFIED NAME.  A method
 * defined inside its class body has a qualified name of just the leaf
 * name - the class is in a different field - while a method defined out
 * of line carries the class in the qualified name itself.  So the index
 * held {@code action} for one shape and {@code Class::action} for the
 * other, and the lookup met the key of one and missed the other.</p>
 *
 * <pre>
 *   // file one - the class that CHECKS
 *   class R405A { public: void action(int *p) { if (p != 0) { print(*p); } } };
 *
 *   // file two - another class with the SAME method name, that does not
 *   class R405B { public: void action(int *p) { print(*p); } };
 *
 *   // file three - the receiver holds a R405A
 *   void r405_goodPath(void) {
 *       R405A *x = new R405A();
 *       int *d = 0;
 *       x-&gt;action(d);          // R405A checks - NOT a defect
 *   }
 * </pre>
 *
 * <p>The summary of "what does the callee do with its parameter" is keyed
 * by the NAME, and two definitions of one method name share it - so the
 * summary held whichever of the two was registered last, the unguarded
 * one.  The call that hands a null pointer to the class that CHECKS was
 * judged against that summary, and reported.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r405-class-owned} - the shape (two classes, one method
 *       name).</li>
 *   <li>{@code c476-r405-single-class} - the NARROWNESS guard: one class
 *       only, which was already right and must stay right.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * two classes with the same method name, and the receiver holding the
 * other one.</p>
 */
public final class R405MatrixCases {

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

    private R405MatrixCases() { }

    /** The class whose method CHECKS the pointer. */
    private static final String CLASS_A =
            "extern void r405_print(int v);\n"
            + "class R405A {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    if (p != 0) {\n"
            + "      r405_print(*p);\n"
            + "    }\n"
            + "  }\n"
            + "};\n";

    /** Another class with the SAME method name - it does NOT check. */
    private static final String CLASS_B =
            "extern void r405_print(int v);\n"
            + "class R405B {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    r405_print(*p);\n"
            + "  }\n"
            + "};\n";

    /** The caller that reaches the class that does NOT check. */
    private static final String CALLER_BAD =
            "extern void r405_print(int v);\n"
            + "class R405B {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "void r405_badPath(void) {\n"
            + "  R405B *x = new R405B();\n"
            + "  int *d = 0;\n"
            + "  x->action(d);\n"
            + "}\n";

    /** The caller that reaches the class that DOES check. */
    private static final String CALLER_GOOD =
            "extern void r405_print(int v);\n"
            + "class R405A {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "void r405_goodPath(void) {\n"
            + "  R405A *x = new R405A();\n"
            + "  int *d = 0;\n"
            + "  x->action(d);\n"
            + "}\n";

    /** The caller of the single class - the narrowness guard. */
    private static final String CALLER_ONLY =
            "extern void r405_print(int v);\n"
            + "class R405B {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "void r405_badPath(void) {\n"
            + "  R405B *x = new R405B();\n"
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

        // ── the shape: two classes with the same method name.
        out.add(cell("c476-r405-class-owned", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r405a.c", CLASS_A},
                    {"r405b.c", CLASS_B},
                    {"r405caller.c", CALLER_BAD},
                },
                "r405_badPath",
                new String[][] {
                    {"r405a.c", CLASS_A},
                    {"r405b.c", CLASS_B},
                    {"r405caller.c", CALLER_GOOD},
                },
                1, 0));

        // ── the narrowness guard: one class only.
        out.add(cell("c476-r405-single-class", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r405only.c", CLASS_B + String.format(CALLER_ONLY, CALL)},
                },
                "r405_badPath",
                new String[][] {
                    {"r405only.c",
                     CLASS_B + String.format(CALLER_ONLY, CALL_GUARDED)},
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
