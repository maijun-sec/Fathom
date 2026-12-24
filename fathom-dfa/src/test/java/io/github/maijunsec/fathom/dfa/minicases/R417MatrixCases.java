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
 * R417: the capability matrix, hundred-and-third edition - the SINK is
 * behind a FILE-SCOPE function pointer of the DIRECT declarator form.
 *
 * <p>R416 taught the reader of the program's function-pointer targets to
 * look at the global table, where the initializer of a file-scope pointer
 * lives.  The TYPEDEF form of the declaration already had its initializer
 * there; the DIRECT declarator form did not - the front end registered the
 * global and emitted no value for it, so the binding was not in the
 * program at all.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r417-funcptr-addr-direct-file-scope} - the shape: the
 *       pointer is a file-scope object of the direct declarator form and
 *       its initializer is the address of the sink.</li>
 *   <li>{@code c78-r417-funcptr-addr-local-control} - the CONTROL: the
 *       same declarator in a local, which R415 covered - it has to keep
 *       working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * source, the same pointer, the same call - and the one thing that differs
 * is the TARGET the pointer holds.</p>
 */
public final class R417MatrixCases {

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

    private R417MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r417_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The shape: the pointer is a file-scope object. */
    private static final String FILE_SCOPE =
            PREAMBLE
            + "int (*r417_fp)(const char *) = &system;\n"
            + "void r417_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r417_fp(buf);\n"
            + "}\n";

    /** The same shape, but the pointer holds a target that is not a sink. */
    private static final String FILE_SCOPE_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "int (*r417_fp)(const char *) = &r417_safe;\n"
            + "void r417_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r417_fp(buf);\n"
            + "}\n";

    /** The CONTROL: the same declarator in a local, which R415 covered. */
    private static final String LOCAL =
            PREAMBLE
            + "void r417_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*fp)(const char *) = &system;\n"
            + "  read(0, buf, 64);\n"
            + "  fp(buf);\n"
            + "}\n";

    /** The same control, but the call goes to a target that is not a sink. */
    private static final String LOCAL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r417_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*fp)(const char *) = &r417_safe;\n"
            + "  read(0, buf, 64);\n"
            + "  fp(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the pointer is a file-scope object of the direct
        //    declarator form, and the front end has to keep its
        //    initializer.
        out.add(cell("c78-r417-funcptr-addr-direct-file-scope", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r417filescope.c", FILE_SCOPE},
                },
                "r417_apply",
                new String[][] {
                    {"r417filescope.c", FILE_SCOPE_QUIET},
                },
                1, 0));

        // ── the CONTROL: the same declarator in a local, which R415
        //    covered.
        out.add(cell("c78-r417-funcptr-addr-local-control", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r417local.c", LOCAL},
                },
                "r417_apply",
                new String[][] {
                    {"r417local.c", LOCAL_QUIET},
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
