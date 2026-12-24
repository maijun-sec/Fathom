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
 * R420: the capability matrix, hundred-and-sixth edition - the COPY of a
 * FILE-SCOPE pointer, initialised from another one.
 *
 * <p>R419 taught the front end to carry the VARIABLE for the copy of a
 * file-scope pointer written in the local direct declarator form.  The
 * copy that lives at FILE SCOPE is a different mechanism: the initializer
 * of a file-scope object has no instruction to live in, so the front end
 * recorded no value for it at all - and the fact was simply not in the
 * IR.</p>
 *
 * <p>The front end now records the initializer of a file-scope copy, and
 * the reader of the program's function-pointer targets reads that shape:
 * the copy is an EDGE to the pointer it copies, the same edge a local copy
 * is.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r420-funcptr-copy-file-scope} - the shape: a file-scope
 *       pointer initialised from another file-scope pointer.</li>
 *   <li>{@code c78-r420-funcptr-copy-file-scope-chain} - the chain: a
 *       file-scope pointer initialised from a file-scope copy, and the
 *       chain has to reach the end.</li>
 *   <li>{@code c78-r420-funcptr-addr-file-scope-control} - the CONTROL: the
 *       file-scope pointer that holds the ADDRESS of a sink, which R416 and
 *       R417 covered - it has to keep working.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * source, the same pointer, the same call - and the one thing that differs
 * is the TARGET the pointer holds.</p>
 */
public final class R420MatrixCases {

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

    private R420MatrixCases() { }

    /** The source that fills the buffer, and the sink that runs it. */
    private static final String PREAMBLE =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "typedef int (*cmd_fn)(const char *);\n";

    /** The target that does not reach a sink. */
    private static final String SAFE_TARGET =
            "static int r420_safe(const char *cmd) {\n"
            + "  return 0;\n"
            + "}\n";

    /** The shape: a file-scope pointer initialised from another one. */
    private static final String FILE_SCOPE_COPY =
            PREAMBLE
            + "cmd_fn r420_g = &system;\n"
            + "cmd_fn r420_copy = r420_g;\n"
            + "void r420_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r420_copy(buf);\n"
            + "}\n";

    /** The same shape, but the copy holds a target that is not a sink. */
    private static final String FILE_SCOPE_COPY_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r420_g = &r420_safe;\n"
            + "cmd_fn r420_copy = r420_g;\n"
            + "void r420_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r420_copy(buf);\n"
            + "}\n";

    /** The chain: a file-scope pointer initialised from a file-scope copy. */
    private static final String FILE_SCOPE_CHAIN =
            PREAMBLE
            + "cmd_fn r420_g = &system;\n"
            + "cmd_fn r420_copy = r420_g;\n"
            + "cmd_fn r420_chain = r420_copy;\n"
            + "void r420_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r420_chain(buf);\n"
            + "}\n";

    /** The same chain, but the target is not a sink. */
    private static final String FILE_SCOPE_CHAIN_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r420_g = &r420_safe;\n"
            + "cmd_fn r420_copy = r420_g;\n"
            + "cmd_fn r420_chain = r420_copy;\n"
            + "void r420_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r420_chain(buf);\n"
            + "}\n";

    /** The CONTROL: the file-scope pointer that holds the ADDRESS. */
    private static final String ADDRESS_CONTROL =
            PREAMBLE
            + "cmd_fn r420_g = &system;\n"
            + "void r420_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r420_g(buf);\n"
            + "}\n";

    /** The same control, with a target that is not a sink. */
    private static final String ADDRESS_CONTROL_QUIET =
            PREAMBLE
            + SAFE_TARGET
            + "cmd_fn r420_g = &r420_safe;\n"
            + "void r420_apply(void) {\n"
            + "  char buf[64];\n"
            + "  read(0, buf, 64);\n"
            + "  r420_g(buf);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape: the file-scope copy.
        out.add(cell("c78-r420-funcptr-copy-file-scope", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r420filescopecopy.c", FILE_SCOPE_COPY},
                },
                "r420_apply",
                new String[][] {
                    {"r420filescopecopyquiet.c", FILE_SCOPE_COPY_QUIET},
                },
                1, 0));

        // ── the chain: the copy of a file-scope copy.
        out.add(cell("c78-r420-funcptr-copy-file-scope-chain", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r420filescopechain.c", FILE_SCOPE_CHAIN},
                },
                "r420_apply",
                new String[][] {
                    {"r420filescopechainquiet.c", FILE_SCOPE_CHAIN_QUIET},
                },
                1, 0));

        // ── the CONTROL: the file-scope pointer that holds the ADDRESS.
        out.add(cell("c78-r420-funcptr-addr-file-scope-control", "CWE-78",
                TaintChecker.class,
                new String[][] {
                    {"r420filescopeaddr.c", ADDRESS_CONTROL},
                },
                "r420_apply",
                new String[][] {
                    {"r420filescopeaddrquiet.c", ADDRESS_CONTROL_QUIET},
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
