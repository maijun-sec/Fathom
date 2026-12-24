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
 * R419: the capability matrix, hundred-and-fifth edition - the COPY of a
 * file-scope pointer, written in the DIRECT declarator form.
 *
 * <p>R418 taught the reader of the program's function-pointer targets the
 * COPY, and the cell it could not write was the one the front end spells
 * differently: the raw-signature recovery cannot read the variable out of
 * a function-typed declarator, so for a copy of a FILE-SCOPE pointer it
 * wrote the NAME down as a string constant - and the reader cannot tell
 * that name from the name of a function.</p>
 *
 * <p>The front end now resolves the file-scope variable, so the copy is a
 * variable reference again - the same shape the typedef form has - and the
 * reader of R418 follows it.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r419-funcptr-copy-direct-declarator} - the shape: the
 *       copy is written in the direct declarator form and the source is a
 *       file-scope pointer.</li>
 *   <li>{@code c78-r419-funcptr-copy-typedef-control} - the CONTROL: the
 *       same copy in the typedef form, which R418 covered - it has to keep
 *       working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * source, the same pointer, the same call - and the one thing that differs
 * is the TARGET the pointer holds.</p>
 */
public final class R419MatrixCases {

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

    private R419MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r419_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The shape: the copy is written in the DIRECT declarator form. */
    private static final String DIRECT_DECLARATOR =
            PREAMBLE
            + "int (*r419_g)(const char *) = &system;\n"
            + "void r419_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*b)(const char *) = r419_g;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /** The same shape, but the copy holds a target that is not a sink. */
    private static final String DIRECT_DECLARATOR_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "int (*r419_g)(const char *) = &r419_safe;\n"
            + "void r419_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*b)(const char *) = r419_g;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /** The CONTROL: the same copy in the typedef form, which R418 covered. */
    private static final String TYPEDEF =
            PREAMBLE
            + "typedef int (*cmd_fn)(const char *);\n"
            + "cmd_fn r419_g = &system;\n"
            + "void r419_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn b = r419_g;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /** The same control, but the copy holds a target that is not a sink. */
    private static final String TYPEDEF_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "typedef int (*cmd_fn)(const char *);\n"
            + "cmd_fn r419_g = &r419_safe;\n"
            + "void r419_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn b = r419_g;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the copy of a file-scope pointer, written in the
        //    direct declarator form.  The front end used to write the
        //    NAME down instead of the variable.
        out.add(cell("c78-r419-funcptr-copy-direct-declarator", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r419directcopy.c", DIRECT_DECLARATOR},
                },
                "r419_apply",
                new String[][] {
                    {"r419directcopyquiet.c", DIRECT_DECLARATOR_QUIET},
                },
                1, 0));

        // ── the CONTROL: the same copy in the typedef form, which R418
        //    covered.
        out.add(cell("c78-r419-funcptr-copy-typedef-control", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r419typedefcopy.c", TYPEDEF},
                },
                "r419_apply",
                new String[][] {
                    {"r419typedefcopyquiet.c", TYPEDEF_QUIET},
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
