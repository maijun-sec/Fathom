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
 * R416: the capability matrix, hundred-and-second edition - the SINK is
 * behind a FILE-SCOPE function pointer.
 *
 * <p>A file-scope function pointer holds its target in the program's
 * global table - the initializer is a constant value - and not in an
 * instruction.  The reader of the program's function-pointer targets walked
 * the instructions of the functions only, so a binding that lives in the
 * global table was invisible: a call through such a pointer reached no
 * sink, whatever the pointer held.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r416-funcptr-addr-file-scope} - the shape: the pointer
 *       is a file-scope object and its initializer is the address of the
 *       sink.</li>
 *   <li>{@code c78-r416-funcptr-addr-local-control} - the CONTROL: the
 *       same binding in a local, which R414 covered - it has to keep
 *       working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * source, the same pointer, the same call - and the one thing that differs
 * is the TARGET the pointer holds.</p>
 *
 * <p>The DIRECT declarator form of the same declaration
 * ({@code int (*fp)(const char *) = &system;}) is a different mechanism:
 * the front end records no initializer for it at all, so it is not a cell
 * here - a unit test pins that silence.</p>
 */
public final class R416MatrixCases {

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

    private R416MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r416_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The shape: the pointer is a file-scope object. */
    private static final String FILE_SCOPE =
            PREAMBLE
            + "cmd_fn r416_fp = &system;\n"
            + "void r416_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r416_fp(buf);\n"
            + "}\n";

    /** The same shape, but the pointer holds a target that is not a sink. */
    private static final String FILE_SCOPE_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r416_fp = &r416_safe;\n"
            + "void r416_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r416_fp(buf);\n"
            + "}\n";

    /** The CONTROL: the same binding in a local, which R414 covered. */
    private static final String LOCAL =
            PREAMBLE
            + "void r416_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = &system;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /** The same control, but the call goes to a target that is not a sink. */
    private static final String LOCAL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r416_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = &r416_safe;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the pointer is a file-scope object, and its
        //    initializer is in the program's global table.
        out.add(cell("c78-r416-funcptr-addr-file-scope", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r416filescope.c", FILE_SCOPE},
                },
                "r416_apply",
                new String[][] {
                    {"r416filescope.c", FILE_SCOPE_QUIET},
                },
                1, 0));

        // ── the CONTROL: the same binding in a local, which R414 covered.
        out.add(cell("c78-r416-funcptr-addr-local-control", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r416local.c", LOCAL},
                },
                "r416_apply",
                new String[][] {
                    {"r416local.c", LOCAL_QUIET},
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
