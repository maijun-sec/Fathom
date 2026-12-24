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
 * R409: the capability matrix, ninety-fifth edition - the RESULT of a
 * call through a function pointer that arrives as a parameter.
 *
 * <p>R408 covered the function pointer that arrives as a parameter, and
 * the value it <b>hands over</b>.  This round is the other end of the
 * same pointer: the value it <b>brings back</b>.</p>
 *
 * <pre>
 *   int *r409_badTarget(void) { return 0; }        // may return null
 *
 *   void r409_apply(int *(*get)(void)) {
 *       int *p = get();                            // the callee does not
 *       r409_print(*p);                            // know WHICH target
 *   }
 *
 *   void r409_badPath(void) {
 *       r409_apply(r409_badTarget);                // only the CALLER knows
 *   }
 * </pre>
 *
 * <p>The fact is <b>split between the two sides of the call</b>:</p>
 *
 * <ul>
 *   <li>the callee says "I dereference the result of the call through my
 *       parameter" - a fact it CAN state;</li>
 *   <li>the caller says "the target I bind may return null" - a fact
 *       only it can state, because only it knows the target.</li>
 * </ul>
 *
 * <p>Neither side can say the whole thing, so the two statements have to
 * meet <b>at the call site</b> - and the verdict lands on the caller,
 * the function that chose the target.  Before the round the engine was
 * silent on the whole shape: the callee's resolution of the call through
 * its parameter found no function, so the result was never known to be
 * null, and the dereference of it was invisible.</p>
 *
 * <p>The same shape with the pointer held as a <b>local</b> is the one
 * R401 covered, and it still works - one cell of this round is the
 * CONTROL for it, so a change that broke the old shape would show up.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r409-funcptr-result-param} - the shape: the pointer
 *       arrives as a parameter and the callee reads through the
 *       result.</li>
 *   <li>{@code c476-r409-funcptr-result-guarded} - the NARROWNESS guard:
 *       the callee CHECKS the result before it reads it, so a null
 *       result is harmless.</li>
 *   <li>{@code c476-r409-funcptr-result-local} - the CONTROL: the pointer
 *       is a local of the caller, which R401 already covered.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same targets, the same callee, the same callers - and the one thing
 * that differs.</p>
 */
public final class R409MatrixCases {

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

    private R409MatrixCases() { }

    /** The two targets: one returns null, one does not. */
    private static final String TARGETS =
            "extern void r409_print(int v);\n"
            + "static int *r409_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r409_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n";

    /** The callee: it reads through the result of the call. */
    private static final String CALLEE =
            "extern void r409_apply(int *(*get)(void));\n"
            + "void r409_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  r409_print(*p);\n"
            + "}\n";

    /** The same callee, but it CHECKS the result before it reads it. */
    private static final String CALLEE_GUARDED =
            "extern void r409_apply(int *(*get)(void));\n"
            + "void r409_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  if (p != 0) {\n"
            + "    r409_print(*p);\n"
            + "  }\n"
            + "}\n";

    /** The callers: the pointer arrives as the callee's parameter. */
    private static final String CALLERS =
            "extern int *r409_badTarget(void);\n"
            + "extern int *r409_goodTarget(void);\n"
            + "extern void r409_apply(int *(*get)(void));\n"
            + "void r409_badPath(void) {\n"
            + "  r409_apply(r409_badTarget);\n"
            + "}\n"
            + "void r409_goodPath(void) {\n"
            + "  r409_apply(r409_goodTarget);\n"
            + "}\n";

    /** The same callers, but the bad one binds the target that does not fail. */
    private static final String CALLERS_QUIET =
            "extern int *r409_badTarget(void);\n"
            + "extern int *r409_goodTarget(void);\n"
            + "extern void r409_apply(int *(*get)(void));\n"
            + "void r409_badPath(void) {\n"
            + "  r409_apply(r409_goodTarget);\n"
            + "}\n"
            + "void r409_goodPath(void) {\n"
            + "  r409_apply(r409_goodTarget);\n"
            + "}\n";

    /** The callers of the CONTROL shape: the pointer is their own local. */
    private static final String CALLERS_LOCAL =
            "extern int *r409_badTarget(void);\n"
            + "extern int *r409_goodTarget(void);\n"
            + "void r409_badPath(void) {\n"
            + "  int *(*get)(void) = r409_badTarget;\n"
            + "  int *p = get();\n"
            + "  r409_print(*p);\n"
            + "}\n"
            + "void r409_goodPath(void) {\n"
            + "  int *(*get)(void) = r409_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r409_print(*p);\n"
            + "}\n";

    /** The same callers, but the bad one binds the target that does not fail. */
    private static final String CALLERS_LOCAL_QUIET =
            "extern int *r409_badTarget(void);\n"
            + "extern int *r409_goodTarget(void);\n"
            + "void r409_badPath(void) {\n"
            + "  int *(*get)(void) = r409_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r409_print(*p);\n"
            + "}\n"
            + "void r409_goodPath(void) {\n"
            + "  int *(*get)(void) = r409_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r409_print(*p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the pointer arrives as a parameter and the
        //    callee reads through the result.
        out.add(cell("c476-r409-funcptr-result-param", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r409param.c", TARGETS + CALLEE + CALLERS},
                },
                "r409_badPath",
                new String[][] {
                    {"r409param.c", TARGETS + CALLEE + CALLERS_QUIET},
                },
                1, 0));

        // ── the NARROWNESS guard: the callee checks the result before
        //    it reads it, so a null result is harmless.
        out.add(cell("c476-r409-funcptr-result-guarded", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r409guarded.c", TARGETS + CALLEE + CALLERS},
                },
                "r409_badPath",
                new String[][] {
                    {"r409guarded.c", TARGETS + CALLEE_GUARDED + CALLERS},
                },
                1, 0));

        // ── the CONTROL: the pointer is the caller's own local, which
        //    R401 already covered - it has to keep working.
        out.add(cell("c476-r409-funcptr-result-local", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r409local.c", TARGETS + CALLERS_LOCAL},
                },
                "r409_badPath",
                new String[][] {
                    {"r409local.c", TARGETS + CALLERS_LOCAL_QUIET},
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
