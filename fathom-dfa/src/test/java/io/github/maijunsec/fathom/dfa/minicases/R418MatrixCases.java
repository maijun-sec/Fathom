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
 * R418: the capability matrix, hundred-and-fourth edition - the SINK is
 * behind the COPY of a function pointer.
 *
 * <p>The reader of the program's function-pointer targets knows three
 * shapes of a binding value: a string constant, the address of a
 * function, and a variable that names a function.  A fourth shape was
 * missing: the COPY.  The value of {@code cmd_fn b = a;} is whatever
 * {@code a} holds, and the reader of a binding value cannot tell that
 * from the address of a function - so the copy was not a binding, and a
 * call through the copy reached no sink.</p>
 *
 * <p>Three cells carry the shape, and they are three places a pointer
 * can live:</p>
 *
 * <ul>
 *   <li>{@code c78-r418-funcptr-copy-local} - the copy is a local of the
 *       function that holds the source.</li>
 *   <li>{@code c78-r418-funcptr-copy-of-file-scope} - the copy is a
 *       local and the source is a file-scope pointer.</li>
 *   <li>{@code c78-r418-funcptr-copy-file-scope} - the copy is a
 *       file-scope pointer, and the assignment that copies it sits in a
 *       function.</li>
 * </ul>
 *
 * <p>A fourth cell carries the CHAIN: a file-scope pointer copied from
 * another file-scope pointer that is itself copied - the chain has to be
 * followed to the end, not one hop.</p>
 *
 * <p>The fifth cell is the CONTROL: the shape R416 and R417 covered -
 * a file-scope pointer that holds the address of a sink - has to keep
 * working.</p>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * source, the same pointer, the same call - and the one thing that differs
 * is the TARGET the pointer holds.</p>
 */
public final class R418MatrixCases {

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

    private R418MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r418_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The copy is a local, and the source is a local too. */
    private static final String COPY_LOCAL =
            PREAMBLE
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*a)(const char *) = &system;\n"
            + "  int (*b)(const char *) = a;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /** The same shape, but the copy holds a target that is not a sink. */
    private static final String COPY_LOCAL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  int (*a)(const char *) = &r418_safe;\n"
            + "  int (*b)(const char *) = a;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /**
     * The copy is a local, and the source is a file-scope pointer.
     *
     * <p>The copy is written in the TYPEDEF form on purpose: the direct
     * declarator form of a copy of a FILE-SCOPE pointer is a different
     * mechanism - the front end cannot read the variable out of a
     * function-typed declarator, so it writes the NAME down as a string
     * constant, and the reader cannot tell that name from the name of a
     * function.  That gap is R419's, and it is why this cell does not
     * use that form.</p>
     */
    private static final String COPY_OF_FILE_SCOPE =
            PREAMBLE
            + "typedef int (*cmd_fn)(const char *);\n"
            + "cmd_fn r418_g = &system;\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn b = r418_g;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /** The same shape, but the copy holds a target that is not a sink. */
    private static final String COPY_OF_FILE_SCOPE_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "typedef int (*cmd_fn)(const char *);\n"
            + "cmd_fn r418_g = &r418_safe;\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  cmd_fn b = r418_g;\n"
            + "  read(0, buf, 64);\n"
            + "  b(buf);\n"
            + "}\n";

    /** The copy is a file-scope pointer, and the assignment is in a function. */
    private static final String COPY_FILE_SCOPE =
            PREAMBLE
            + "int (*r418_g)(const char *) = &system;\n"
            + "int (*r418_h)(const char *);\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  r418_h = r418_g;\n"
            + "  read(0, buf, 64);\n"
            + "  r418_h(buf);\n"
            + "}\n";

    /** The same shape, but the copy holds a target that is not a sink. */
    private static final String COPY_FILE_SCOPE_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "int (*r418_g)(const char *) = &r418_safe;\n"
            + "int (*r418_h)(const char *);\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  r418_h = r418_g;\n"
            + "  read(0, buf, 64);\n"
            + "  r418_h(buf);\n"
            + "}\n";

    /** The CONTROL: the shape R416 and R417 covered. */
    private static final String CONTROL =
            PREAMBLE
            + "int (*r418_g)(const char *) = &system;\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r418_g(buf);\n"
            + "}\n";

    /** The same control, but the pointer holds a target that is not a sink. */
    private static final String CONTROL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "int (*r418_g)(const char *) = &r418_safe;\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r418_g(buf);\n"
            + "}\n";

    /**
     * A CHAIN of file-scope copies.
     *
     * <p>The chain has to be followed to the end: the first pointer is
     * copied from the second, and the second is copied from the one that
     * holds the sink - so the first reaches the sink too.</p>
     */
    private static final String CHAIN =
            PREAMBLE
            + "typedef int (*cmd_fn)(const char *);\n"
            + "cmd_fn r418_g = &system;\n"
            + "cmd_fn r418_a;\n"
            + "cmd_fn r418_b;\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  r418_a = r418_b;\n"
            + "  r418_b = r418_g;\n"
            + "  read(0, buf, 64);\n"
            + "  r418_a(buf);\n"
            + "}\n";

    /** The same shape, but the chain ends at a target that is not a sink. */
    private static final String CHAIN_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "typedef int (*cmd_fn)(const char *);\n"
            + "cmd_fn r418_g = &r418_safe;\n"
            + "cmd_fn r418_a;\n"
            + "cmd_fn r418_b;\n"
            + "void r418_apply(void) {\n"
            + "  char buf[64];\n"
            + "  r418_a = r418_b;\n"
            + "  r418_b = r418_g;\n"
            + "  read(0, buf, 64);\n"
            + "  r418_a(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the copy is a local, and the source is a local.
        out.add(cell("c78-r418-funcptr-copy-local", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r418copylocal.c", COPY_LOCAL},
                },
                "r418_apply",
                new String[][] {
                    {"r418copylocalquiet.c", COPY_LOCAL_QUIET},
                },
                1, 0));

        // ── the shape: the copy is a local, and the source is a
        //    file-scope pointer.
        out.add(cell("c78-r418-funcptr-copy-of-file-scope", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r418copyoffile.c", COPY_OF_FILE_SCOPE},
                },
                "r418_apply",
                new String[][] {
                    {"r418copyoffilequiet.c", COPY_OF_FILE_SCOPE_QUIET},
                },
                1, 0));

        // ── the shape: the copy is a file-scope pointer, and the
        //    assignment that copies it sits in a function.
        out.add(cell("c78-r418-funcptr-copy-file-scope", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r418copyfile.c", COPY_FILE_SCOPE},
                },
                "r418_apply",
                new String[][] {
                    {"r418copyfilequiet.c", COPY_FILE_SCOPE_QUIET},
                },
                1, 0));

        // ── the CONTROL: the shape R416 and R417 covered.
        out.add(cell("c78-r418-funcptr-addr-file-scope-control", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r418control.c", CONTROL},
                },
                "r418_apply",
                new String[][] {
                    {"r418controlquiet.c", CONTROL_QUIET},
                },
                1, 0));

        // ── the shape: a CHAIN of file-scope copies.  The chain has to
        //    be followed to the end.
        out.add(cell("c78-r418-funcptr-copy-chain", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r418chain.c", CHAIN},
                },
                "r418_apply",
                new String[][] {
                    {"r418chainquiet.c", CHAIN_QUIET},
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
