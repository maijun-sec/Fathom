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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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
import io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker;

/**
 * R447: the capability matrix, hundred-and-thirty-second edition - the storage
 * duration decides whether a local is uninitialised.
 *
 * <p>A local that the function never gives a value is read before it is
 * written:</p>
 *
 * <pre>
 *   int x;
 *   use(x);
 * </pre>
 *
 * <p>The call-argument pattern used to ask "is the argument <em>pointer-like</em>?",
 * which was a proxy for the question it meant to ask, and the proxy was wrong
 * in both directions.  A SCALAR local is not pointer-like, so it was never
 * reported - that is Juliet's CWE-457 {@code int} / {@code long} /
 * {@code int64_t} / {@code double} family, silent as a whole.  A file-scope
 * pointer IS pointer-like, so it was reported - although a file-scope object
 * has static storage duration, is zero-initialised, and reading it is defined
 * behaviour.</p>
 *
 * <p>The discriminator is the storage duration the front end records for the
 * declaration (R369): only an AUTOMATIC local can be uninitialised.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r447-scalar-local} - the corpus's own shape: a scalar
 *       local that is read before it is written.</li>
 *   <li>{@code c457-r447-file-scope-object} - the same shape with the
 *       declaration moved to file scope: the object is zero-initialised, so
 *       the read is defined behaviour and the report has to go away.</li>
 *   <li>{@code c457-r447-static-local} - the same shape with a block-scope
 *       {@code static}: static storage duration, zero-initialised, quiet.</li>
 * </ul>
 *
 * <p>Every reporting half pins the function the finding has to sit on.</p>
 */
public final class R447MatrixCases {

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

    private R447MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void use(int v);\n"
            + "extern void usePtr(char *s);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The corpus's own shape: a SCALAR local that is read before it is
        //    written.  The pointer-shaped sibling of this was the only one the
        //    checker knew.
        out.add(cell("c457-r447-scalar-local", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r447scalar.c",
                        DECL
                        + "void r447_scalar(void) {\n"
                        + "  int data;\n"
                        + "  use(data);\n"
                        + "}\n"},
                },
                "r447_scalar",
                new String[][] {
                    {"r447scalarquiet.c",
                        DECL
                        + "void r447_scalar(void) {\n"
                        + "  int data = 1;\n"
                        + "  use(data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The same shape with the declaration at FILE scope.  A file-scope
        //    object has static storage duration: it is zero-initialised before
        //    the program starts, so reading it is defined behaviour.  The old
        //    pointer-shaped rule reported it anyway.
        out.add(cell("c457-r447-file-scope-object", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r447scope.c",
                        DECL
                        + "void r447_scope(void) {\n"
                        + "  char *data;\n"
                        + "  usePtr(data);\n"
                        + "}\n"},
                },
                "r447_scope",
                new String[][] {
                    {"r447scopequiet.c",
                        DECL
                        + "char *g_data;\n"
                        + "void r447_scope(void) {\n"
                        + "  usePtr(g_data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── A block-scope STATIC: static storage duration as well, so it is
        //    zero-initialised too - and the read is defined behaviour.
        out.add(cell("c457-r447-static-local", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r447static.c",
                        DECL
                        + "void r447_static(void) {\n"
                        + "  long data;\n"
                        + "  use(data);\n"
                        + "}\n"},
                },
                "r447_static",
                new String[][] {
                    {"r447staticquiet.c",
                        DECL
                        + "void r447_static(void) {\n"
                        + "  static long data;\n"
                        + "  use(data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The CALLER hands its local to a callee that takes it BY
        //    REFERENCE.  The callee's write lands in the caller's object,
        //    so the value the caller reads afterwards is the callee's
        //    business - not the caller's to call uninitialised.
        //
        //    The two halves are the same program with a different callee:
        //    one that writes through the reference and one that does not.
        out.add(cell("c457-r447-reference-write", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r447refcaller.cpp",
                        DECL
                        + "void r447_ref_source(int &data);\n"
                        + "void r447_ref(void) {\n"
                        + "  int data;\n"
                        + "  r447_ref_source(data);\n"
                        + "  use(data);\n"
                        + "}\n"},
                    {"r447refsource.cpp",
                        "void r447_ref_source(int &data) {\n"
                        + "  ;\n"
                        + "}\n"},
                },
                "r447_ref",
                new String[][] {
                    {"r447refquietcaller.cpp",
                        DECL
                        + "void r447_ref_source(int &data);\n"
                        + "void r447_ref(void) {\n"
                        + "  int data;\n"
                        + "  r447_ref_source(data);\n"
                        + "  use(data);\n"
                        + "}\n"},
                    {"r447refquietsource.cpp",
                        "void r447_ref_source(int &data) {\n"
                        + "  data = 1;\n"
                        + "}\n"},
                },
                2, 0));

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
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * The guards of the round: shapes that must stay SILENT.
     *
     * <p>The first is a PARAMETER: the caller hands the callee a value, so the
     * callee reads a defined one (the R174 C-ABI rule).  A rule that asked
     * "is the name a local of this function?" without the ABI rule would report
     * every call that passes its own parameter.</p>
     *
     * <p>The second is the RESULT of a call: the value belongs to the callee,
     * and the callee is where an uninitialised value would be reported.  A rule
     * that read "the argument has no initialisation evidence" without asking
     * "does this function declare it?" would report here.</p>
     *
     * <p>These cases are NOT cells: a cell has a reporting half and a quiet
     * half, and these have only a quiet side.</p>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r447-parameter",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r447param.c",
                        DECL
                        + "void r447_param(int data) {\n"
                        + "  use(data);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r447-call-result",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r447result.c",
                        "extern void usePtr(char *s);\n"
                        + "extern char *get(void);\n"
                        + "void r447_result(void) {\n"
                        + "  usePtr(get());\n"
                        + "}\n")
                .build());
        // A POINTER local that a callee writes through a REFERENCE: the
        // old rule reported it (the argument is pointer-like), and it is
        // wrong - the callee's write lands in the caller's object.  This
        // guard is the one that tells the cross-function half of the
        // round apart from the old rule.
        out.add(MiniCase.builder("c457-r447-reference-write-pointer",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r447ptr.cpp",
                        "extern void usePtr(char *s);\n"
                        + "void r447_ptr_source(char *&data);\n"
                        + "void r447_ptr(void) {\n"
                        + "  char *data;\n"
                        + "  r447_ptr_source(data);\n"
                        + "  usePtr(data);\n"
                        + "}\n")
                .file("r447ptrsource.cpp",
                        "void r447_ptr_source(char *&data) {\n"
                        + "  data = 0;\n"
                        + "}\n")
                .build());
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
