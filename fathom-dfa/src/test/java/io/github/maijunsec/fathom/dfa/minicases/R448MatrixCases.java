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
 * R448: the capability matrix, hundred-and-thirty-third edition - the value a
 * local holds and the storage behind a pointer are two things.
 *
 * <p>R447 made the call-argument pattern fire on a SCALAR local, and that
 * exposed two questions the checker was answering with one mechanism:</p>
 *
 * <ol>
 *   <li><b>the value</b> - "does this variable hold a defined value?"  A
 *       call's result is a value the callee produced, and a value read
 *       through a parameter is the CALLER's object, so the caller's state
 *       answers it;</li>
 *   <li><b>the storage</b> - "is the storage this pointer designates
 *       initialised?"  An allocation returns a defined pointer and
 *       UNINITIALISED storage, so a call's result says nothing about
 *       it.</li>
 * </ol>
 *
 * <p>The two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r448-caller-object} - the corpus's own shape: the
 *       callee reads the caller's object through a pointer parameter.  The
 *       caller's object decides, so the two halves are the same program
 *       with the caller initialising the object or not.</li>
 *   <li>{@code c457-r448-value-and-storage} - one local, two questions:
 *       read as a VALUE it is defined (a call's result), read THROUGH it
 *       the storage behind it is not initialised.</li>
 * </ul>
 *
 * <p>Every reporting half pins the function the finding has to sit on.</p>
 */
public final class R448MatrixCases {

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

    private R448MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void use(int v);\n"
            + "extern void usePtr(int *p);\n";

    /** The callee of the caller-object cells. */
    private static final String SINK =
            "extern void use(int v);\n"
            + "void r448_sink(int *dataPtr) {\n"
            + "  int copy = *dataPtr;\n"
            + "  use(copy);\n"
            + "}\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The caller's OBJECT decides.  The callee reads the caller's
        //    object through a pointer parameter, so the value it holds is
        //    the caller's value - and the caller's state is the only place
        //    that state can be seen.
        //
        //    The reporting half is the corpus's own shape (Juliet CWE-773's
        //    `int data = *dataPtr;`) with a caller that never gives the
        //    object a value; the quiet half is the same program with a
        //    caller that does.
        out.add(cell("c457-r448-caller-object", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r448caller.c",
                        "extern void r448_sink(int *dataPtr);\n"
                        + "void r448_caller(void) {\n"
                        + "  int data;\n"
                        + "  r448_sink(&data);\n"
                        + "}\n"},
                    {"r448sink.c", SINK},
                },
                "r448_sink",
                new String[][] {
                    {"r448callerquiet.c",
                        "extern void r448_sink(int *dataPtr);\n"
                        + "void r448_caller(void) {\n"
                        + "  int data = 1;\n"
                        + "  r448_sink(&data);\n"
                        + "}\n"},
                    {"r448sinkquiet.c", SINK},
                },
                1, 0));

        // ── One local, TWO questions.  The local holds the result of a
        //    call, so the VALUE is defined - but the storage behind it is
        //    not initialised, and reading through it is the defect.
        //
        //    A rule that answered the value question with the storage
        //    question (or the other way round) would report the quiet half
        //    or miss the reporting half.
        out.add(cell("c457-r448-value-and-storage", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r448storage.c",
                        "extern int *getBuffer(void);\n"
                        + "extern void use(int v);\n"
                        + "void r448_value(void) {\n"
                        + "  int *data = getBuffer();\n"
                        + "  use(data[0]);\n"
                        + "}\n"},
                },
                "r448_value",
                new String[][] {
                    {"r448value.c",
                        "extern int *getBuffer(void);\n"
                        + "extern void usePtr(int *p);\n"
                        + "void r448_value(void) {\n"
                        + "  int *data = getBuffer();\n"
                        + "  usePtr(data);\n"
                        + "}\n"},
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
     * <p>All three are the same shape - a callee that reads the caller's
     * object - with an object the caller did NOT have to initialise:</p>
     *
     * <ul>
     *   <li>a FILE-SCOPE object: static storage duration, zero-initialised
     *       before the program starts;</li>
     *   <li>a block-scope STATIC: static storage duration as well;</li>
     *   <li>an object the caller filled from a CALL's result: the result is
     *       a value the callee produced.</li>
     * </ul>
     *
     * <p>Each of them is a case the old rule reported, so each of them says
     * something about the round.</p>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r448-caller-global",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r448globalcaller.c",
                        "extern void r448_sink(int *dataPtr);\n"
                        + "int g_data;\n"
                        + "void r448_caller(void) {\n"
                        + "  r448_sink(&g_data);\n"
                        + "}\n")
                .file("r448globalsink.c", SINK)
                .build());
        out.add(MiniCase.builder("c457-r448-caller-static",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r448staticcaller.c",
                        "extern void r448_sink(int *dataPtr);\n"
                        + "void r448_caller(void) {\n"
                        + "  static int s_data;\n"
                        + "  r448_sink(&s_data);\n"
                        + "}\n")
                .file("r448staticsink.c", SINK)
                .build());
        out.add(MiniCase.builder("c457-r448-caller-call-result",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r448callcaller.c",
                        "extern void r448_sink(int *dataPtr);\n"
                        + "extern int getValue(void);\n"
                        + "void r448_caller(void) {\n"
                        + "  int data = getValue();\n"
                        + "  r448_sink(&data);\n"
                        + "}\n")
                .file("r448callsink.c", SINK)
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
