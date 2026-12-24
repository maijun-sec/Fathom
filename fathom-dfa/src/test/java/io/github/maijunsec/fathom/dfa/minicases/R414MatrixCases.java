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
 * R414: the capability matrix, hundredth edition - the SINK is behind a
 * function pointer that holds the ADDRESS of the sink.
 *
 * <p>R413 taught the engine to read a function pointer's value when the
 * value is a string constant ({@code funcPtr = "system";}) or a variable
 * that names a function ({@code funcPtr = system;}).  The front end
 * produces a third shape when the source takes the address of the
 * function:</p>
 *
 * <pre>
 *   funcPtr = &amp;system;        // a constant that carries an AddressOf
 * </pre>
 *
 * <p>In TAC the address of an object is a VALUE inside a constant - the
 * operand kinds are only variables and constants - so the reader saw a
 * constant whose payload was not a string and gave up.  The binding was
 * never recorded, so a sink behind the pointer was never reached.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r414-funcptr-addr-local} - the shape: the binding and
 *       the call sit in the same function.</li>
 *   <li>{@code c78-r414-funcptr-addr-cross-function} - the binding sits in
 *       another function, so the pointer is a file-scope object and the
 *       binding travels with the object.</li>
 *   <li>{@code c78-r414-funcptr-addr-cross-file} - the binding sits in
 *       another TRANSLATION UNIT.</li>
 *   <li>{@code c78-r414-funcptr-plain-control} - the CONTROL: the same
 *       shape written without the address-of, which R413 covered - it has
 *       to keep working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the
 * same source, the same pointer, the same call - and the one thing that
 * differs is the TARGET the pointer holds.</p>
 */
public final class R414MatrixCases {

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

    private R414MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r414_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The binding and the call sit in the same function. */
    private static final String LOCAL =
            PREAMBLE
            + "void r414_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = &system;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /** The same shape, but the pointer holds a target that is not a sink. */
    private static final String LOCAL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r414_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = &r414_safe;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /** The binding sits in another function of the same unit. */
    private static final String CROSS_FUNCTION =
            PREAMBLE
            + "cmd_fn r414_cb;\n"
            + "void r414_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r414_cb(buf);\n"
            + "}\n"
            + "void r414_bind(void) {\n"
            + "  r414_cb = &system;\n"
            + "}\n";

    /** The same shape, but the binder hands over a target that is not a sink. */
    private static final String CROSS_FUNCTION_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r414_cb;\n"
            + "void r414_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r414_cb(buf);\n"
            + "}\n"
            + "void r414_bind(void) {\n"
            + "  r414_cb = &r414_safe;\n"
            + "}\n";

    /** The binding unit of the CROSS-FILE shape. */
    private static final String BIND_UNIT =
            PREAMBLE
            + "cmd_fn r414_cb;\n"
            + "void r414_bind(void) {\n"
            + "  r414_cb = &system;\n"
            + "}\n";

    /** The same unit, but the binder hands over a target that is not a sink. */
    private static final String BIND_UNIT_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r414_cb;\n"
            + "void r414_bind(void) {\n"
            + "  r414_cb = &r414_safe;\n"
            + "}\n";

    /** The calling unit of the CROSS-FILE shape. */
    private static final String CALL_UNIT =
            PREAMBLE
            + "cmd_fn r414_cb;\n"
            + "void r414_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r414_cb(buf);\n"
            + "}\n";

    /** The CONTROL: the same shape without the address-of, which R413 covered. */
    private static final String PLAIN =
            PREAMBLE
            + "void r414_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = system;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /** The same control, but the call goes to a target that is not a sink. */
    private static final String PLAIN_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r414_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn fn = r414_safe;\n"
            + "  read(0, buf, 64);\n"
            + "  fn(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the binding and the call sit in the same function.
        out.add(cell("c78-r414-funcptr-addr-local", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r414local.c", LOCAL},
                },
                "r414_apply",
                new String[][] {
                    {"r414local.c", LOCAL_QUIET},
                },
                1, 0));

        // ── the binding sits in another function, so the pointer is a
        //    file-scope object and the binding travels with it.
        out.add(cell("c78-r414-funcptr-addr-cross-function", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r414cross.c", CROSS_FUNCTION},
                },
                "r414_apply",
                new String[][] {
                    {"r414cross.c", CROSS_FUNCTION_QUIET},
                },
                1, 0));

        // ── the binding sits in another TRANSLATION UNIT: the object has
        //    to be the same one for the whole program.
        out.add(cell("c78-r414-funcptr-addr-cross-file", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r414bind.c", BIND_UNIT},
                    {"r414call.c", CALL_UNIT},
                },
                "r414_apply",
                new String[][] {
                    {"r414bind.c", BIND_UNIT_QUIET},
                    {"r414call.c", CALL_UNIT},
                },
                1, 0));

        // ── the CONTROL: the same shape without the address-of, which
        //    R413 covered.
        out.add(cell("c78-r414-funcptr-plain-control", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r414plain.c", PLAIN},
                },
                "r414_apply",
                new String[][] {
                    {"r414plain.c", PLAIN_QUIET},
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
