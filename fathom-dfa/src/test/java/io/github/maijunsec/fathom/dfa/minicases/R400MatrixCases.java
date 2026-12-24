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
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R400: the capability matrix, eighty-sixth edition - the gate's guess
 * yields to the caller's fact.
 *
 * <p>The Juliet CWE-476 flow 22 family is a gate: the caller writes a
 * global, and the sink - in another translation unit - dereferences its
 * parameter only when that global says so.</p>
 *
 * <pre>
 *   // the caller
 *   int ..._goodG2BGlobal = 0;
 *   static void goodG2B() {
 *       char *data = "Good";        // the FIX: the value is not null
 *       ..._goodG2BGlobal = 1;
 *       ..._goodG2BSink(data);      // the sink, in another file
 *   }
 *
 *   // the sink
 *   void ..._goodG2BSink(char *data) {
 *       if (..._goodG2BGlobal) {
 *           printHexCharLine(data[0]);   // the dereference, unguarded
 *       }
 *   }
 * </pre>
 *
 * <p>The engine's "global gating" rule fired on every argument of every
 * call from a caller that writes a global, and it said the argument was
 * null.  The caller had just handed over the address of a string
 * literal - a value that is not null - so the rule claimed a null the
 * caller had denied, and the sink reported a null dereference on a
 * program that has none.</p>
 *
 * <p>A guess may not contradict a fact.  The caller's value reaches the
 * callee, and a value that NAMES AN OBJECT - the address of a named
 * object, of a heap object, of a static string - is not a null pointer.
 * The rule yields to it.</p>
 *
 * <p>Three cells carry the round, and they differ in the VALUE the
 * caller hands over - the one thing that decides the verdict:</p>
 *
 * <ul>
 *   <li>{@code c476-r400-gate-string} - the address of a static string.
 *       The string literal is a shape the address reader did not know
 *       before this round.</li>
 *   <li>{@code c476-r400-gate-object} - the address of the caller's own
 *       local.</li>
 *   <li>{@code c476-r400-gate-heap} - the address of a heap object, in
 *       C++.  The IR lowers that shape as an allocation, so the two
 *       readings have to be two.</li>
 * </ul>
 *
 * <p>Each cell's quiet half is the TWIN of its report half: the same
 * two translation units, the same gate, the same sink - and the one
 * value that differs.  The report half hands over a null, and that is a
 * defect: the caller hands a null to a sink that dereferences it.</p>
 */
public final class R400MatrixCases {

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

    private R400MatrixCases() { }

    /** The sink, in the translation unit of its own. */
    private static final String SINK =
            "extern int r400Global;\n"
            + "extern void r400_print(char c);\n"
            + "void r400_sink(char *p) {\n"
            + "  if (r400Global) {\n"
            + "    r400_print(p[0]);\n"
            + "  }\n"
            + "}\n";

    /** The caller: it hands over a null - the defect. */
    private static final String CALLER_NULL =
            "int r400Global = 0;\n"
            + "extern void r400_sink(char *p);\n"
            + "void r400_path(void) {\n"
            + "  char *p = 0;\n"
            + "  r400Global = 1;\n"
            + "  r400_sink(p);\n"
            + "}\n";

    /** The caller: it hands over the address of a static string. */
    private static final String CALLER_STRING =
            "int r400Global = 0;\n"
            + "extern void r400_sink(char *p);\n"
            + "void r400_path(void) {\n"
            + "  char *p = \"text\";\n"
            + "  r400Global = 1;\n"
            + "  r400_sink(p);\n"
            + "}\n";

    /** The caller: it hands over the address of its own local. */
    private static final String CALLER_OBJECT =
            "int r400Global = 0;\n"
            + "extern void r400_sink(char *p);\n"
            + "void r400_path(void) {\n"
            + "  char local = 7;\n"
            + "  char *p = &local;\n"
            + "  r400Global = 1;\n"
            + "  r400_sink(p);\n"
            + "}\n";

    /** The C++ caller: it hands over the address of a heap object. */
    private static final String CALLER_HEAP =
            "int r400Global = 0;\n"
            + "extern void r400_sink(char *p);\n"
            + "void r400_path(void) {\n"
            + "  char *p = new char;\n"
            + "  r400Global = 1;\n"
            + "  r400_sink(p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the address of a static string.  The string literal is a
        // shape the address reader did not know before this round.
        out.add(cell("c476-r400-gate-string", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r400sink.c", SINK},
                    {"r400caller.c", CALLER_NULL},
                },
                "r400_path",
                new String[][] {
                    {"r400sink.c", SINK},
                    {"r400caller.c", CALLER_STRING},
                },
                2, 0));

        // ── the address of the caller's own local.
        out.add(cell("c476-r400-gate-object", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r400sink.c", SINK},
                    {"r400caller.c", CALLER_NULL},
                },
                "r400_path",
                new String[][] {
                    {"r400sink.c", SINK},
                    {"r400caller.c", CALLER_OBJECT},
                },
                2, 0));

        // ── the address of a heap object.  The IR lowers `new` as an
        // ALLOCATION, not as a call, so the two readings have to be two.
        out.add(cell("c476-r400-gate-heap", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r400sink.cpp", SINK},
                    {"r400caller.cpp", CALLER_NULL},
                },
                "r400_path",
                new String[][] {
                    {"r400sink.cpp", SINK},
                    {"r400caller.cpp", CALLER_HEAP},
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
