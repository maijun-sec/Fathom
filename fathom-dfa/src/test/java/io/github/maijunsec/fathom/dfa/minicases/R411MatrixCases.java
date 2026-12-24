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
 * R411: the capability matrix, ninety-seventh edition - the RESULT of a
 * call through a function pointer that arrives as a parameter, and that
 * the callee RETURNS to the caller.
 *
 * <p>R409 covered the result when the callee reads it itself; R410
 * covered the result when the callee hands it to another function that
 * reads it.  This round is the third end: the callee does not read the
 * result at all - it hands it <b>back</b>.</p>
 *
 * <pre>
 *   int *r411_badTarget(void) { return 0; }        // may return null
 *
 *   int *r411_apply(int *(*get)(void)) {
 *       return get();                              // the return value IS
 *   }                                              // the result
 *
 *   void r411_badPath(void) {
 *       int *p = r411_apply(r411_badTarget);       // only the CALLER knows
 *       r411_print(*p);                            // the target
 *   }
 * </pre>
 *
 * <p>Here the callee does not read the result, so it cannot say "the
 * result may be null" - the target decides, and the target is the
 * caller's.  What the callee CAN say is "my return value is the result of
 * the call through my parameter", and the caller says the rest: "the
 * target I bind may return null" and "I read the value".  All three
 * halves meet at the call site, and the verdict lands on the caller.</p>
 *
 * <p>Before the round the engine was silent on the whole shape: the
 * callee's body never returns a null literal, so the call's result was
 * never known to be null, and the caller's read of it was invisible.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r411-funcptr-result-returned} - the shape: the callee
 *       returns the result and the caller reads it.</li>
 *   <li>{@code c476-r411-funcptr-result-returned-copy} - the callee
 *       returns the result through a COPY, so the reader has to follow
 *       the copy chain.</li>
 *   <li>{@code c476-r411-funcptr-result-returned-guarded} - the
 *       NARROWNESS guard: the CALLER checks the value before it reads
 *       it, so a null result is harmless.</li>
 *   <li>{@code c476-r411-funcptr-result-returned-local} - the CONTROL:
 *       the pointer is a local of the caller, which R401 already
 *       covered.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same targets, the same callee, the same callers - and the one thing
 * that differs.</p>
 */
public final class R411MatrixCases {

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

    private R411MatrixCases() { }

    /** The two targets: one returns null, one does not. */
    private static final String TARGETS =
            "extern void r411_print(int v);\n"
            + "static int *r411_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r411_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n";

    /** The callee: it RETURNS the result of the call through its parameter. */
    private static final String CALLEE =
            "extern int *r411_apply(int *(*get)(void));\n"
            + "int *r411_apply(int *(*get)(void)) {\n"
            + "  return get();\n"
            + "}\n";

    /** The same callee, but it returns the result through a COPY. */
    private static final String CALLEE_COPY =
            "extern int *r411_apply(int *(*get)(void));\n"
            + "int *r411_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  return p;\n"
            + "}\n";

    /** The callers: the pointer arrives as the callee's parameter. */
    private static final String CALLERS =
            "extern int *r411_badTarget(void);\n"
            + "extern int *r411_goodTarget(void);\n"
            + "extern int *r411_apply(int *(*get)(void));\n"
            + "void r411_badPath(void) {\n"
            + "  int *p = r411_apply(r411_badTarget);\n"
            + "  r411_print(*p);\n"
            + "}\n"
            + "void r411_goodPath(void) {\n"
            + "  int *p = r411_apply(r411_goodTarget);\n"
            + "  r411_print(*p);\n"
            + "}\n";

    /** The same callers, but the bad one binds the target that does not fail. */
    private static final String CALLERS_QUIET =
            "extern int *r411_badTarget(void);\n"
            + "extern int *r411_goodTarget(void);\n"
            + "extern int *r411_apply(int *(*get)(void));\n"
            + "void r411_badPath(void) {\n"
            + "  int *p = r411_apply(r411_goodTarget);\n"
            + "  r411_print(*p);\n"
            + "}\n"
            + "void r411_goodPath(void) {\n"
            + "  int *p = r411_apply(r411_goodTarget);\n"
            + "  r411_print(*p);\n"
            + "}\n";

    /** The same callers, but the bad one CHECKS the value before reading it. */
    private static final String CALLERS_GUARDED =
            "extern int *r411_badTarget(void);\n"
            + "extern int *r411_goodTarget(void);\n"
            + "extern int *r411_apply(int *(*get)(void));\n"
            + "void r411_badPath(void) {\n"
            + "  int *p = r411_apply(r411_badTarget);\n"
            + "  if (p != 0) {\n"
            + "    r411_print(*p);\n"
            + "  }\n"
            + "}\n"
            + "void r411_goodPath(void) {\n"
            + "  int *p = r411_apply(r411_goodTarget);\n"
            + "  if (p != 0) {\n"
            + "    r411_print(*p);\n"
            + "  }\n"
            + "}\n";

    /** The callers of the CONTROL shape: the pointer is their own local. */
    private static final String CALLERS_LOCAL =
            "extern int *r411_badTarget(void);\n"
            + "extern int *r411_goodTarget(void);\n"
            + "void r411_badPath(void) {\n"
            + "  int *(*get)(void) = r411_badTarget;\n"
            + "  int *p = get();\n"
            + "  r411_print(*p);\n"
            + "}\n"
            + "void r411_goodPath(void) {\n"
            + "  int *(*get)(void) = r411_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r411_print(*p);\n"
            + "}\n";

    /** The same callers, but the bad one binds the target that does not fail. */
    private static final String CALLERS_LOCAL_QUIET =
            "extern int *r411_badTarget(void);\n"
            + "extern int *r411_goodTarget(void);\n"
            + "void r411_badPath(void) {\n"
            + "  int *(*get)(void) = r411_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r411_print(*p);\n"
            + "}\n"
            + "void r411_goodPath(void) {\n"
            + "  int *(*get)(void) = r411_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r411_print(*p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the callee returns the result and the caller reads
        //    it.
        out.add(cell("c476-r411-funcptr-result-returned", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r411returned.c", TARGETS + CALLEE + CALLERS},
                },
                "r411_badPath",
                new String[][] {
                    {"r411returned.c", TARGETS + CALLEE + CALLERS_QUIET},
                },
                1, 0));

        // ── the NARROWNESS guard: the caller checks the value before it
        //    reads it, so a null result is harmless.
        out.add(cell("c476-r411-funcptr-result-returned-guarded", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r411guarded.c", TARGETS + CALLEE + CALLERS},
                },
                "r411_badPath",
                new String[][] {
                    {"r411guarded.c", TARGETS + CALLEE + CALLERS_GUARDED},
                },
                1, 0));

        // ── the result is returned through a COPY: the callee puts it in
        //    a local and returns that.
        out.add(cell("c476-r411-funcptr-result-returned-copy", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r411copy.c", TARGETS + CALLEE_COPY + CALLERS},
                },
                "r411_badPath",
                new String[][] {
                    {"r411copy.c", TARGETS + CALLEE_COPY + CALLERS_QUIET},
                },
                1, 0));

        // ── the CONTROL: the pointer is the caller's own local, which
        //    R401 already covered - it has to keep working.
        out.add(cell("c476-r411-funcptr-result-returned-local", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r411local.c", TARGETS + CALLERS_LOCAL},
                },
                "r411_badPath",
                new String[][] {
                    {"r411local.c", TARGETS + CALLERS_LOCAL_QUIET},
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
