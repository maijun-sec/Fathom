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
 * R412: the capability matrix, ninety-eighth edition - the callback is a
 * FILE-SCOPE function pointer.
 *
 * <p>R401 covered a function pointer that a function holds in its own
 * LOCAL variable: the binding and the call sat in the same function, so
 * the engine could read the binding off the function's own table.  This
 * round is the other half of the object: a file-scope function pointer is
 * ONE object of the whole program, so the binding may sit in a function
 * that has nothing to do with the call.</p>
 *
 * <pre>
 *   static int *(*r412_get)(void);      // the file-scope callback
 *
 *   void r412_apply(void) {
 *       int *p = r412_get();            // called through here
 *       r412_print(*p);                 // the result may be null
 *   }
 *
 *   void r412_badPath(void) {
 *       r412_get = r412_badTarget;       // bound over there
 *       r412_apply();
 *   }
 * </pre>
 *
 * <p>Before the round the engine was silent on the whole shape, and the
 * reason was in the FRONT END, not in the analysis: the declarator of a
 * pointer-to-function carries its name on a NESTED declarator, so the
 * declaration was DROPPED - and with it the fact that the object is a
 * file-scope one at all.  Without that fact the scope table had no key
 * for the name, so the assignment was filed as a LOCAL one and only the
 * function that made it could see it.  The analysis side needed nothing:
 * once the declaration is registered, the binding travels with the
 * OBJECT and the call site reads it.</p>
 *
 * <p>Five cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r412-funcptr-global-cross-function} - the shape: the
 *       binding sits in another function of the same unit.</li>
 *   <li>{@code c476-r412-funcptr-global-cross-function-guarded} - the
 *       NARROWNESS guard: the caller checks the result before it reads
 *       it, so a null result is harmless.</li>
 *   <li>{@code c476-r412-funcptr-global-apart} - the binding sits in a
 *       function that is neither the caller nor the callee.</li>
 *   <li>{@code c476-r412-funcptr-global-cross-file} - the binding sits in
 *       another TRANSLATION UNIT, so the object has to be the same one
 *       for the whole program.</li>
 *   <li>{@code c476-r412-funcptr-global-same-function} - the CONTROL: the
 *       binding and the call sit in the same function, which the engine
 *       already covered - it has to keep working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same targets, the same callee, the same callers - and the one thing
 * that differs.</p>
 */
public final class R412MatrixCases {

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

    private R412MatrixCases() { }

    /** The two targets: one returns null, one does not. */
    private static final String TARGETS =
            "extern void r412_print(int v);\n"
            + "static int *r412_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r412_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n";

    /** The file-scope callback, the caller of it and the binder. */
    private static final String CROSS_FUNCTION =
            TARGETS
            + "static int *(*r412_get)(void);\n"
            + "void r412_apply(void) {\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n"
            + "void r412_badPath(void) {\n"
            + "  r412_get = r412_badTarget;\n"
            + "  r412_apply();\n"
            + "}\n";

    /** The same shape, but the binder hands over the target that does not fail. */
    private static final String CROSS_FUNCTION_QUIET =
            TARGETS
            + "static int *(*r412_get)(void);\n"
            + "void r412_apply(void) {\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n"
            + "void r412_badPath(void) {\n"
            + "  r412_get = r412_goodTarget;\n"
            + "  r412_apply();\n"
            + "}\n";

    /** The same shape, but the caller CHECKS the result before it reads it. */
    private static final String CROSS_FUNCTION_GUARDED =
            TARGETS
            + "static int *(*r412_get)(void);\n"
            + "void r412_apply(void) {\n"
            + "  int *p = r412_get();\n"
            + "  if (p != 0) {\n"
            + "    r412_print(*p);\n"
            + "  }\n"
            + "}\n"
            + "void r412_badPath(void) {\n"
            + "  r412_get = r412_badTarget;\n"
            + "  r412_apply();\n"
            + "}\n";

    /** The same shape, but the binding sits in a function of its own. */
    private static final String APART =
            TARGETS
            + "static int *(*r412_get)(void);\n"
            + "void r412_setUp(void) {\n"
            + "  r412_get = r412_badTarget;\n"
            + "}\n"
            + "void r412_apply(void) {\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n"
            + "void r412_badPath(void) {\n"
            + "  r412_setUp();\n"
            + "  r412_apply();\n"
            + "}\n";

    /** The same shape, but the binder hands over the target that does not fail. */
    private static final String APART_QUIET =
            TARGETS
            + "static int *(*r412_get)(void);\n"
            + "void r412_setUp(void) {\n"
            + "  r412_get = r412_goodTarget;\n"
            + "}\n"
            + "void r412_apply(void) {\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n"
            + "void r412_badPath(void) {\n"
            + "  r412_setUp();\n"
            + "  r412_apply();\n"
            + "}\n";

    /** The CONTROL: the binding and the call sit in the same function. */
    private static final String SAME_FUNCTION =
            TARGETS
            + "static int *(*r412_get)(void);\n"
            + "void r412_badPath(void) {\n"
            + "  r412_get = r412_badTarget;\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n";

    /** The same control, but the binder hands over the target that does not fail. */
    private static final String SAME_FUNCTION_QUIET =
            TARGETS
            + "static int *(*r412_get)(void);\n"
            + "void r412_badPath(void) {\n"
            + "  r412_get = r412_goodTarget;\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n";

    /**
     * The binding unit of the CROSS-FILE shape: the callback has EXTERNAL
     * linkage, so it is one object for the whole program.
     */
    private static final String BIND_UNIT =
            "extern void r412_print(int v);\n"
            + "static int *r412_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r412_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n"
            + "int *(*r412_get)(void);\n"
            + "void r412_bind(void) {\n"
            + "  r412_get = r412_badTarget;\n"
            + "}\n";

    /** The same unit, but the binder hands over the target that does not fail. */
    private static final String BIND_UNIT_QUIET =
            "extern void r412_print(int v);\n"
            + "static int *r412_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r412_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n"
            + "int *(*r412_get)(void);\n"
            + "void r412_bind(void) {\n"
            + "  r412_get = r412_goodTarget;\n"
            + "}\n";

    /** The calling unit of the CROSS-FILE shape. */
    private static final String CALL_UNIT =
            "extern void r412_print(int v);\n"
            + "int *(*r412_get)(void);\n"
            + "void r412_apply(void) {\n"
            + "  int *p = r412_get();\n"
            + "  r412_print(*p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the binding sits in another function.
        out.add(cell("c476-r412-funcptr-global-cross-function", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r412cross.c", CROSS_FUNCTION},
                },
                "r412_apply",
                new String[][] {
                    {"r412cross.c", CROSS_FUNCTION_QUIET},
                },
                1, 0));

        // ── the NARROWNESS guard: the caller checks the result before it
        //    reads it, so a null result is harmless.
        out.add(cell("c476-r412-funcptr-global-cross-function-guarded", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r412guard.c", CROSS_FUNCTION},
                },
                "r412_apply",
                new String[][] {
                    {"r412guard.c", CROSS_FUNCTION_GUARDED},
                },
                1, 0));

        // ── the binding sits in a function that is neither the caller nor
        //    the callee.
        out.add(cell("c476-r412-funcptr-global-apart", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r412apart.c", APART},
                },
                "r412_apply",
                new String[][] {
                    {"r412apart.c", APART_QUIET},
                },
                1, 0));

        // ── the binding sits in another TRANSLATION UNIT: the object has
        //    to be the same one for the whole program.
        out.add(cell("c476-r412-funcptr-global-cross-file", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r412bind.c", BIND_UNIT},
                    {"r412call.c", CALL_UNIT},
                },
                "r412_apply",
                new String[][] {
                    {"r412bind.c", BIND_UNIT_QUIET},
                    {"r412call.c", CALL_UNIT},
                },
                1, 0));

        // ── the CONTROL: the binding and the call sit in the same
        //    function, which the engine already covered.
        out.add(cell("c476-r412-funcptr-global-same-function", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r412same.c", SAME_FUNCTION},
                },
                "r412_badPath",
                new String[][] {
                    {"r412same.c", SAME_FUNCTION_QUIET},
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
