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
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R415: the capability matrix, hundred-and-first edition - the SINK is
 * behind a DIRECT pointer declarator that holds the address of the sink.
 *
 * <p>R414 taught the engine the ADDRESS as a binding value, but only for
 * the shape whose declaration survives the front end: the typedef form
 * ({@code cmd_fn fn = &amp;system;}).  The direct declarator form
 * ({@code int (*fp)(const char *) = &amp;system;}) is a different
 * mechanism: the recovery of that declaration accepts a plain identifier
 * only, so the address did not match, and the whole DECLARATION was
 * dropped - with it the binding the pointer holds.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r415-funcptr-addr-direct-local} - the shape: a LOCAL
 *       pointer with a direct declarator, initialised with the address of
 *       the sink.</li>
 *   <li>{@code c78-r415-funcptr-plain-direct-control} - the CONTROL: the
 *       same declarator without the address-of, which R413 covered - it
 *       has to keep working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same source, the same pointer, the same call - and the one thing that
 * differs is the TARGET the pointer holds.</p>
 *
 * <p>The file-scope shape of the same declarator is a PURE NEGATIVE - the
 * declaration is registered there but its initializer is deferred, so the
 * binding is not in the program yet.  A cell whose reporting half is zero
 * is not a matrix cell (it would pin nothing); it is pinned by the unit
 * test instead, and it is left open on purpose.</p>
 */
public final class R415MatrixCases {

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

    private R415MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r415_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The shape: a LOCAL pointer with a direct declarator. */
    private static final String LOCAL =
            PREAMBLE
            + "void r415_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*fp)(const char *) = &system;\n"
            + "  read(0, buf, 64);\n"
            + "  fp(buf);\n"
            + "}\n";

    /** The same shape, but the pointer holds a target that is not a sink. */
    private static final String LOCAL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r415_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*fp)(const char *) = &r415_safe;\n"
            + "  read(0, buf, 64);\n"
            + "  fp(buf);\n"
            + "}\n";

    /** The CONTROL: the same declarator without the address-of. */
    private static final String PLAIN =
            PREAMBLE
            + "void r415_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*fp)(const char *) = system;\n"
            + "  read(0, buf, 64);\n"
            + "  fp(buf);\n"
            + "}\n";

    /** The same control, but the call goes to a target that is not a sink. */
    private static final String PLAIN_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r415_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*fp)(const char *) = r415_safe;\n"
            + "  read(0, buf, 64);\n"
            + "  fp(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: a local pointer with a direct declarator, holding
        //    the address of the sink.
        out.add(cell("c78-r415-funcptr-addr-direct-local", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r415local.c", LOCAL},
                },
                "r415_apply",
                new String[][] {
                    {"r415local.c", LOCAL_QUIET},
                },
                1, 0));

        // ── the CONTROL: the same declarator without the address-of,
        //    which R413 covered.
        out.add(cell("c78-r415-funcptr-plain-direct-control", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r415plain.c", PLAIN},
                },
                "r415_apply",
                new String[][] {
                    {"r415plain.c", PLAIN_QUIET},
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
