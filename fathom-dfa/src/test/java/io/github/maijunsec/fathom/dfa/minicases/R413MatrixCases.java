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
 * R413: the capability matrix, ninety-ninth edition - the SINK is behind a
 * function pointer.
 *
 * <p>The taint checker decides whether a call is a sink by the NAME the
 * call carries.  A direct call carries the name of the function it goes
 * to ({@code system(buf)} carries {@code system}), and the name is
 * matched against the sink family.  A call through a function pointer
 * carries the name of the POINTER ({@code fn(buf)} carries {@code fn}),
 * and that name is no function's name - so the call was not a sink, and
 * the value that reached it was never reported.</p>
 *
 * <p>The pointer's VALUE is the name of the function it holds, and the
 * IR says so: {@code cmd_fn fn = system;} lowers to an assignment of
 * the function reference to the pointer.  The taint side did not read
 * it - the table that holds the bindings was the null-dereference
 * checker's own, and the taint side could not see it.  R413 made the
 * table a reader of the program and gave both sides the same one, so
 * the two sides name the same target the same way.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r413-funcptr-sink-local} - the shape: the binding and
 *       the call sit in the same function, and the target is a sink of
 *       the library.</li>
 *   <li>{@code c78-r413-funcptr-sink-cross-function} - the binding sits in
 *       another function, so the pointer is a file-scope object and the
 *       binding travels with the object.</li>
 *   <li>{@code c78-r413-funcptr-sink-cross-file} - the binding sits in
 *       another TRANSLATION UNIT.</li>
 *   <li>{@code c78-r413-funcptr-sink-direct} - the CONTROL: a direct call
 *       to the same sink, which the engine already covered - it has to
 *       keep working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same source, the same pointer, the same call - and the one thing that
 * differs is the TARGET the pointer holds.</p>
 */
public final class R413MatrixCases {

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

    private R413MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r413_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The binding and the call sit in the same function. */
    private static final String LOCAL =
            PREAMBLE
            + "void r413_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = system;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /** The same shape, but the pointer holds a target that is not a sink. */
    private static final String LOCAL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r413_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = r413_safe;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /** The binding sits in another function of the same unit. */
    private static final String CROSS_FUNCTION =
            PREAMBLE
            + "cmd_fn r413_cb;\n"
            + "void r413_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r413_cb(buf);\n"
            + "}\n"
            + "void r413_bind(void) {\n"
            + "  r413_cb = system;\n"
            + "}\n";

    /** The same shape, but the binder hands over a target that is not a sink. */
    private static final String CROSS_FUNCTION_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r413_cb;\n"
            + "void r413_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r413_cb(buf);\n"
            + "}\n"
            + "void r413_bind(void) {\n"
            + "  r413_cb = r413_safe;\n"
            + "}\n";

    /** The binding unit of the CROSS-FILE shape. */
    private static final String BIND_UNIT =
            PREAMBLE
            + "cmd_fn r413_cb;\n"
            + "void r413_bind(void) {\n"
            + "  r413_cb = system;\n"
            + "}\n";

    /** The same unit, but the binder hands over a target that is not a sink. */
    private static final String BIND_UNIT_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r413_cb;\n"
            + "void r413_bind(void) {\n"
            + "  r413_cb = r413_safe;\n"
            + "}\n";

    /** The calling unit of the CROSS-FILE shape. */
    private static final String CALL_UNIT =
            PREAMBLE
            + "cmd_fn r413_cb;\n"
            + "void r413_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r413_cb(buf);\n"
            + "}\n";

    /** The CONTROL: a direct call to the same sink. */
    private static final String DIRECT =
            PREAMBLE
            + "void r413_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  system(buf);\n"
            + "}\n";

    /** The same control, but the call goes to a target that is not a sink. */
    private static final String DIRECT_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r413_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r413_safe(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the binding and the call sit in the same function.
        out.add(cell("c78-r413-funcptr-sink-local", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r413local.c", LOCAL},
                },
                "r413_apply",
                new String[][] {
                    {"r413local.c", LOCAL_QUIET},
                },
                1, 0));

        // ── the binding sits in another function, so the pointer is a
        //    file-scope object and the binding travels with it.
        out.add(cell("c78-r413-funcptr-sink-cross-function", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r413cross.c", CROSS_FUNCTION},
                },
                "r413_apply",
                new String[][] {
                    {"r413cross.c", CROSS_FUNCTION_QUIET},
                },
                1, 0));

        // ── the binding sits in another TRANSLATION UNIT: the object has
        //    to be the same one for the whole program.
        out.add(cell("c78-r413-funcptr-sink-cross-file", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r413bind.c", BIND_UNIT},
                    {"r413call.c", CALL_UNIT},
                },
                "r413_apply",
                new String[][] {
                    {"r413bind.c", BIND_UNIT_QUIET},
                    {"r413call.c", CALL_UNIT},
                },
                1, 0));

        // ── the CONTROL: a direct call to the same sink, which the engine
        //    already covered.
        out.add(cell("c78-r413-funcptr-sink-direct", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r413direct.c", DIRECT},
                },
                "r413_apply",
                new String[][] {
                    {"r413direct.c", DIRECT_QUIET},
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
