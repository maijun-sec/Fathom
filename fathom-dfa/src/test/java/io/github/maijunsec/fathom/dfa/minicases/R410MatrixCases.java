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
 * R410: the capability matrix, ninety-sixth edition - the RESULT of a
 * call through a function pointer that arrives as a parameter, and
 * TRAVELS ON to another function that reads it.
 *
 * <p>R409 covered the result when the callee reads through it itself.
 * This round is the same result one function further: the callee hands
 * it over, and the reader lives in the function it hands it to.</p>
 *
 * <pre>
 *   int *r410_badTarget(void) { return 0; }        // may return null
 *
 *   void r410_consume(int *p) {
 *       r410_print(*p);                            // the reader is HERE
 *   }
 *
 *   void r410_apply(int *(*get)(void)) {
 *       int *p = get();                            // the callee does not
 *       r410_consume(p);                           // know WHICH target
 *   }
 *
 *   void r410_badPath(void) {
 *       r410_apply(r410_badTarget);                // only the CALLER knows
 *   }
 * </pre>
 *
 * <p>The fact is still <b>split between the two sides of the call</b>:</p>
 *
 * <ul>
 *   <li>the callee says "the result of the call through my parameter
 *       reaches a dereference" - a fact it CAN state;</li>
 *   <li>the caller says "the target I bind may return null" - a fact only
 *       it can state, because only it knows the target.</li>
 * </ul>
 *
 * <p>Before the round the engine was silent on the shape: the callee
 * reads no pointer of its own, so its own null set never holds the
 * result, and the caller cannot see that the result is read at all - the
 * reading happens in a third function.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r410-funcptr-result-travel} - the shape: the result
 *       travels on to a function that reads it.</li>
 *   <li>{@code c476-r410-funcptr-result-travel-guarded} - the NARROWNESS
 *       guard: the callee CHECKS the result before it hands it on, so a
 *       null result is harmless.</li>
 *   <li>{@code c476-r410-funcptr-result-travel-two-hops} - the CHAIN: the
 *       result travels through two functions before anybody reads it.</li>
 *   <li>{@code c476-r410-funcptr-result-travel-local} - the CONTROL: the
 *       pointer is a local of the caller, which R401 already covered.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same targets, the same callee, the same callers - and the one thing
 * that differs.</p>
 */
public final class R410MatrixCases {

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

    private R410MatrixCases() { }

    /** The two targets: one returns null, one does not. */
    private static final String TARGETS =
            "extern void r410_print(int v);\n"
            + "static int *r410_badTarget(void) {\n"
            + "  return 0;\n"
            + "}\n"
            + "static int *r410_goodTarget(void) {\n"
            + "  int local = 7;\n"
            + "  return &local;\n"
            + "}\n";

    /** The reader: it lives in ANOTHER function. */
    private static final String CONSUMER =
            "static void r410_consume(int *p) {\n"
            + "  r410_print(*p);\n"
            + "}\n";

    /** The callee: it hands the result on. */
    private static final String CALLEE =
            "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  r410_consume(p);\n"
            + "}\n";

    /** The same callee, but it CHECKS the result before it hands it on. */
    private static final String CALLEE_GUARDED =
            "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  if (p != 0) {\n"
            + "    r410_consume(p);\n"
            + "  }\n"
            + "}\n";

    /** The middle of the chain: it hands the result on once more. */
    private static final String MIDDLE =
            "static void r410_mid(int *p) {\n"
            + "  r410_consume(p);\n"
            + "}\n";

    /** The callee of the CHAIN shape: it hands the result to the middle. */
    private static final String CALLEE_CHAIN =
            "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_apply(int *(*get)(void)) {\n"
            + "  int *p = get();\n"
            + "  r410_mid(p);\n"
            + "}\n";

    /** The callers: the pointer arrives as the callee's parameter. */
    private static final String CALLERS =
            "extern int *r410_badTarget(void);\n"
            + "extern int *r410_goodTarget(void);\n"
            + "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_badPath(void) {\n"
            + "  r410_apply(r410_badTarget);\n"
            + "}\n"
            + "void r410_goodPath(void) {\n"
            + "  r410_apply(r410_goodTarget);\n"
            + "}\n";

    /** The same callers, but the bad one binds the target that does not fail. */
    private static final String CALLERS_QUIET =
            "extern int *r410_badTarget(void);\n"
            + "extern int *r410_goodTarget(void);\n"
            + "extern void r410_apply(int *(*get)(void));\n"
            + "void r410_badPath(void) {\n"
            + "  r410_apply(r410_goodTarget);\n"
            + "}\n"
            + "void r410_goodPath(void) {\n"
            + "  r410_apply(r410_goodTarget);\n"
            + "}\n";

    /** The callers of the CONTROL shape: the pointer is their own local. */
    private static final String CALLERS_LOCAL =
            "extern int *r410_badTarget(void);\n"
            + "extern int *r410_goodTarget(void);\n"
            + "void r410_badPath(void) {\n"
            + "  int *(*get)(void) = r410_badTarget;\n"
            + "  int *p = get();\n"
            + "  r410_consume(p);\n"
            + "}\n"
            + "void r410_goodPath(void) {\n"
            + "  int *(*get)(void) = r410_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r410_consume(p);\n"
            + "}\n";

    /** The same callers, but the bad one binds the target that does not fail. */
    private static final String CALLERS_LOCAL_QUIET =
            "extern int *r410_badTarget(void);\n"
            + "extern int *r410_goodTarget(void);\n"
            + "void r410_badPath(void) {\n"
            + "  int *(*get)(void) = r410_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r410_consume(p);\n"
            + "}\n"
            + "void r410_goodPath(void) {\n"
            + "  int *(*get)(void) = r410_goodTarget;\n"
            + "  int *p = get();\n"
            + "  r410_consume(p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the result travels on to a function that reads it.
        out.add(cell("c476-r410-funcptr-result-travel", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r410travel.c", TARGETS + CONSUMER + CALLEE + CALLERS},
                },
                "r410_badPath",
                new String[][] {
                    {"r410travel.c", TARGETS + CONSUMER + CALLEE + CALLERS_QUIET},
                },
                1, 0));

        // ── the NARROWNESS guard: the callee checks the result before it
        //    hands it on, so a null result is harmless.
        out.add(cell("c476-r410-funcptr-result-travel-guarded", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r410guarded.c", TARGETS + CONSUMER + CALLEE + CALLERS},
                },
                "r410_badPath",
                new String[][] {
                    {"r410guarded.c", TARGETS + CONSUMER + CALLEE_GUARDED
                            + CALLERS},
                },
                1, 0));

        // ── the CHAIN: the result travels through two functions before
        //    anybody reads it.
        out.add(cell("c476-r410-funcptr-result-travel-two-hops", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r410chain.c", TARGETS + CONSUMER + MIDDLE + CALLEE_CHAIN
                            + CALLERS},
                },
                "r410_badPath",
                new String[][] {
                    {"r410chain.c", TARGETS + CONSUMER + MIDDLE + CALLEE_CHAIN
                            + CALLERS_QUIET},
                },
                1, 0));

        // ── the CONTROL: the pointer is the caller's own local, which
        //    R401 already covered - it has to keep working.
        out.add(cell("c476-r410-funcptr-result-travel-local", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r410local.c", TARGETS + CONSUMER + CALLERS_LOCAL},
                },
                "r410_badPath",
                new String[][] {
                    {"r410local.c", TARGETS + CONSUMER + CALLERS_LOCAL_QUIET},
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
