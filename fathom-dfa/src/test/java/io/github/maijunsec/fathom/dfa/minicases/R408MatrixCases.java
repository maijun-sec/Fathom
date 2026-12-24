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
 * R408: the capability matrix, ninety-fourth edition - a function pointer
 * that arrives AS A PARAMETER.
 *
 * <p>R401 covered the function pointer a function <b>holds</b>: a local of
 * its own, assigned the name of the function it points at.  The pointer
 * that arrives as a <b>formal parameter</b> is the other shape, and it is
 * the one a callee cannot speak about:</p>
 *
 * <pre>
 *   void r408_apply(void (*fp)(int *), int *p) {
 *       fp(p);                       // the callee does not know WHICH fp
 *   }
 *
 *   void r408_badPath(void) {
 *       int *d = 0;
 *       r408_apply(r408_badSink, d);   // only the CALLER knows
 *   }
 * </pre>
 *
 * <p>The callee holds the pointer and calls through it, but the function
 * the pointer holds is only known by the caller that bound it.  So the
 * fact "the value I hand over is dereferenced" cannot be a summary of the
 * callee - it belongs to the call site, the same line R301 draws between
 * a callee's statement about itself and a caller's statement about one
 * call.</p>
 *
 * <p>Before the round the engine was silent on the whole shape: the
 * call through the parameter named no function, so the chain died on the
 * first hop and the null pointer reached the sink unseen.</p>
 *
 * <p>Five cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r408-funcptr-param} - the shape: the pointer
 *       arrives as the parameter of the helper.</li>
 *   <li>{@code c476-r408-funcptr-param-chain} - the pointer travels one
 *       function further, so the helper only HANDS it on and the binding
 *       has to be followed down the chain.</li>
 *   <li>{@code c476-r408-funcptr-param-cross-file} - the helper in one
 *       translation unit and the callers in another.</li>
 *   <li>{@code c476-r408-funcptr-param-own-local} - the NARROWNESS guard:
 *       the helper hands the pointer its OWN local, so the caller's null
 *       pointer never reaches the target and the call site must stay
 *       quiet.</li>
 *   <li>{@code c476-r408-funcptr-param-local-bind} - the caller binds the
 *       pointer through a LOCAL variable of its own; the binding is still
 *       the caller's statement.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * sinks, the same helper, the same pointer - and the one value that
 * differs.  The report half hands a NULL to the sink that does not check
 * its pointer; the quiet half hands that same caller a value that is not
 * null, so the only defect left in the program is the good caller's call,
 * which has no defect at all.  The good caller binds the sink that DOES
 * check, and it stays silent in both halves - that is the half of the
 * round that says the binding is per call site and not per program.</p>
 */
public final class R408MatrixCases {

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

    private R408MatrixCases() { }

    /** The two sinks: one checks its pointer, one does not. */
    private static final String SINKS =
            "extern void r408_print(int value);\n"
            + "void r408_badSink(int *p) {\n"
            + "  r408_print(*p);\n"
            + "}\n"
            + "void r408_goodSink(int *p) {\n"
            + "  if (p != 0) {\n"
            + "    r408_print(*p);\n"
            + "  }\n"
            + "}\n";

    /** The helper: the pointer arrives as ITS parameter. */
    private static final String HELPER =
            "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_apply(void (*fp)(int *), int *p) {\n"
            + "  fp(p);\n"
            + "}\n";

    /**
     * The same helper, but it hands the pointer its OWN local - so the
     * caller's null pointer never reaches the target at all.
     */
    private static final String HELPER_OWN_LOCAL =
            "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_apply(void (*fp)(int *), int *p) {\n"
            + "  int local = 7;\n"
            + "  fp(&local);\n"
            + "}\n";

    /**
     * The helper of the chain: it only HANDS the pointer on, so it never
     * calls through it itself.
     */
    private static final String HELPER_CHAIN =
            "extern void r408_apply2(void (*fp)(int *), int *p);\n"
            + "extern void r408_apply1(void (*fp)(int *), int *p);\n"
            + "void r408_apply2(void (*fp)(int *), int *p) {\n"
            + "  fp(p);\n"
            + "}\n"
            + "void r408_apply1(void (*fp)(int *), int *p) {\n"
            + "  r408_apply2(fp, p);\n"
            + "}\n";

    /** The two callers, each binding the pointer to its own sink. */
    private static final String CALLERS =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_goodSink(int *p);\n"
            + "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply(r408_badSink, p);\n"
            + "}\n"
            + "void r408_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply(r408_goodSink, p);\n"
            + "}\n";

    /** The same callers, but the bad one hands over a value that is not null. */
    private static final String CALLERS_QUIET =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_goodSink(int *p);\n"
            + "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int local = 7;\n"
            + "  int *p = &local;\n"
            + "  r408_apply(r408_badSink, p);\n"
            + "}\n"
            + "void r408_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply(r408_goodSink, p);\n"
            + "}\n";

    /** The callers of the chain: they bind the pointer the same way. */
    private static final String CALLERS_CHAIN =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_goodSink(int *p);\n"
            + "extern void r408_apply1(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply1(r408_badSink, p);\n"
            + "}\n"
            + "void r408_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply1(r408_goodSink, p);\n"
            + "}\n";

    /** The same callers of the chain, with the bad one handing over a value. */
    private static final String CALLERS_CHAIN_QUIET =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_goodSink(int *p);\n"
            + "extern void r408_apply1(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int local = 7;\n"
            + "  int *p = &local;\n"
            + "  r408_apply1(r408_badSink, p);\n"
            + "}\n"
            + "void r408_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  r408_apply1(r408_goodSink, p);\n"
            + "}\n";

    /**
     * The callers that bind the pointer through a LOCAL variable of their
     * own - the shape a real program uses when the target is chosen.
     */
    private static final String CALLERS_LOCAL_BIND =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_goodSink(int *p);\n"
            + "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*local)(int *) = r408_badSink;\n"
            + "  r408_apply(local, p);\n"
            + "}\n"
            + "void r408_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*local)(int *) = r408_goodSink;\n"
            + "  r408_apply(local, p);\n"
            + "}\n";

    /**
     * The same callers, but the bad one binds the pointer to the sink that
     * DOES check - so the program has no defect left.
     */
    private static final String CALLERS_LOCAL_BIND_QUIET =
            "extern void r408_badSink(int *p);\n"
            + "extern void r408_goodSink(int *p);\n"
            + "extern void r408_apply(void (*fp)(int *), int *p);\n"
            + "void r408_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*local)(int *) = r408_goodSink;\n"
            + "  r408_apply(local, p);\n"
            + "}\n"
            + "void r408_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*local)(int *) = r408_goodSink;\n"
            + "  r408_apply(local, p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the pointer arrives as the parameter of the helper.
        out.add(cell("c476-r408-funcptr-param", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r408param.c", SINKS + HELPER + CALLERS},
                },
                "r408_badPath",
                new String[][] {
                    {"r408param.c", SINKS + HELPER + CALLERS_QUIET},
                },
                1, 0));

        // ── the pointer travels one function further: the helper only
        //    hands it on, so the binding has to be followed down.
        out.add(cell("c476-r408-funcptr-param-chain", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r408chain.c", SINKS + HELPER_CHAIN + CALLERS_CHAIN},
                },
                "r408_badPath",
                new String[][] {
                    {"r408chain.c", SINKS + HELPER_CHAIN + CALLERS_CHAIN_QUIET},
                },
                1, 0));

        // ── the helper in one translation unit and the callers in
        //    another: the binding crosses the file boundary.
        out.add(cell("c476-r408-funcptr-param-cross-file", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r408helper.c", SINKS + HELPER},
                    {"r408callers.c", CALLERS},
                },
                "r408_badPath",
                new String[][] {
                    {"r408helper.c", SINKS + HELPER},
                    {"r408callers.c", CALLERS_QUIET},
                },
                1, 0));

        // ── the NARROWNESS guard: the helper hands the pointer its OWN
        //    local, so the caller's null pointer never reaches the target
        //    - the call site must not report it.
        out.add(cell("c476-r408-funcptr-param-own-local", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r408ownlocal.c", SINKS + HELPER + CALLERS},
                },
                "r408_badPath",
                new String[][] {
                    {"r408ownlocal.c", SINKS + HELPER_OWN_LOCAL + CALLERS},
                },
                1, 0));

        // ── the caller binds the pointer through a LOCAL variable of its
        //    own: the binding is still the caller's statement.
        out.add(cell("c476-r408-funcptr-param-local-bind", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r408localbind.c", SINKS + HELPER + CALLERS_LOCAL_BIND},
                },
                "r408_badPath",
                new String[][] {
                    {"r408localbind.c", SINKS + HELPER
                     + CALLERS_LOCAL_BIND_QUIET},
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
