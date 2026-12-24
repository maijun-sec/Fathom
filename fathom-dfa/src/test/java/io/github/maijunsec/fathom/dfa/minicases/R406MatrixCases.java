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
 * R406: the capability matrix, ninety-second edition - a method the
 * receiver INHERITS is not the one the call runs.
 *
 * <p>A member call reaches the definition its receiver's class OWNS.  A
 * class that does not define the method INHERITS it, and the definition
 * it inherits is the one the call runs.  The lookup asked the receiver's
 * own class, and a class that does not define the method has no entry
 * there - so the call fell back to the summary that is keyed by the
 * NAME, and that summary belongs to whichever definition of the name the
 * program registered last.</p>
 *
 * <pre>
 *   // file one - the base class, whose action CHECKS the pointer
 *   class R406Base { public: void action(int *p) { if (p != 0) { print(*p); } } };
 *
 *   // file two - another class with the SAME method name, that does not
 *   class R406Other { public: void action(int *p) { print(*p); } };
 *
 *   // file three - the receiver's dynamic type INHERITS action
 *   class R406Derived : public R406Base { ... };
 *   void r406_inherited(void) {
 *       R406Base *b = new R406Derived();
 *       int *d = 0;
 *       b-&gt;action(d);          // reaches R406Base::action, which CHECKS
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
 *   <li>{@code c476-r406-inherited} - the shape (the receiver inherits
 *       the method).</li>
 *   <li>{@code c476-r406-override} - the NARROWNESS guard: the receiver's
 *       class defines its OWN method, so the walk up the hierarchy must
 *       stop there and not reach the base class - the most derived
 *       definition is the one virtual dispatch runs.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * classes with the same method names, and the receiver holding the other
 * class - or the same program with a guard around the call.</p>
 */
public final class R406MatrixCases {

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

    private R406MatrixCases() { }

    /** The base class - its action CHECKS the pointer. */
    private static final String BASE =
            "extern void r406_print(int v);\n"
            + "class R406Base {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    if (p != 0) {\n"
            + "      r406_print(*p);\n"
            + "    }\n"
            + "  }\n"
            + "};\n";

    /** Another class with the SAME method name - it does NOT check. */
    private static final String OTHER =
            "extern void r406_print(int v);\n"
            + "class R406Other {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    r406_print(*p);\n"
            + "  }\n"
            + "};\n";

    /**
     * The derived class and the caller: the receiver's dynamic type
     * INHERITS {@code action} from the base class.
     */
    private static final String DERIVED_CALLER =
            "extern void r406_print(int v);\n"
            + "class R406Base {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "class R406Derived : public R406Base {\n"
            + "public:\n"
            + "  void other(int *p) {\n"
            + "    r406_print(*p);\n"
            + "  }\n"
            + "};\n"
            + "void r406_inherited(void) {\n"
            + "  R406Base *b = new R406Derived();\n"
            + "  int *data = 0;\n"
            + "  b->action(data);\n"
            + "}\n";

    /** The control: the receiver's class DEFINES the method. */
    private static final String CONTROL_CALLER =
            "extern void r406_print(int v);\n"
            + "class R406Other {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "void r406_own(void) {\n"
            + "  R406Other *o = new R406Other();\n"
            + "  int *data = 0;\n"
            + "  o->action(data);\n"
            + "}\n";

    /**
     * The narrowness guard: the derived class defines its OWN method,
     * and it does NOT check the pointer.
     */
    private static final String OVERRIDE_CALLER =
            "extern void r406_print(int v);\n"
            + "class R406Base {\n"
            + "public:\n"
            + "  void action(int *p);\n"
            + "};\n"
            + "class R406Derived : public R406Base {\n"
            + "public:\n"
            + "  void action(int *p) {\n"
            + "    r406_print(*p);\n"
            + "  }\n"
            + "};\n"
            + "void r406_own(void) {\n"
            + "  R406Derived *o = new R406Derived();\n"
            + "  int *data = 0;\n"
            + "%s"
            + "}\n";

    /** The unguarded call - the defect. */
    private static final String CALL =
            "  o->action(data);\n";

    /** The guarded call - the same program without the defect. */
    private static final String CALL_GUARDED =
            "  if (data != 0) {\n"
            + "    o->action(data);\n"
            + "  }\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the receiver INHERITS the method.
        out.add(cell("c476-r406-inherited", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r406base.c", BASE},
                    {"r406other.c", OTHER},
                    {"r406control.c", CONTROL_CALLER},
                },
                "r406_own",
                new String[][] {
                    {"r406base.c", BASE},
                    {"r406other.c", OTHER},
                    {"r406derived.c", DERIVED_CALLER},
                },
                1, 0));

        // ── the narrowness guard: the receiver's class defines its own.
        out.add(cell("c476-r406-override", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r406base.c", BASE},
                    {"r406override.c",
                     String.format(OVERRIDE_CALLER, CALL)},
                },
                "r406_own",
                new String[][] {
                    {"r406base.c", BASE},
                    {"r406override.c",
                     String.format(OVERRIDE_CALLER, CALL_GUARDED)},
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
