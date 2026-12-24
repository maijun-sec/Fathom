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
 * R401: the capability matrix, eighty-seventh edition - the function
 * pointer's table belongs to the function that holds the pointer.
 *
 * <p>A function pointer is a LOCAL of the function that holds it, and two
 * functions may both name their local {@code funcPtr}.  The engine's
 * table of "what may this pointer hold" was keyed by the pointer
 * variable's name alone, so the two functions' locals shared one entry
 * and the entry held the targets of BOTH.</p>
 *
 * <pre>
 *   void bad() {
 *       TwoIntsClass *data = NULL;
 *       void (*funcPtr)(TwoIntsClass *) = badSink;   // no guard in badSink
 *       funcPtr(data);
 *   }
 *   void goodB2G() {
 *       TwoIntsClass *data = NULL;
 *       void (*funcPtr)(TwoIntsClass *) = goodB2GSink; // the guard is in here
 *       funcPtr(data);
 *   }
 * </pre>
 *
 * <p>⇒ the good side's call was judged against the BAD side's sink: the
 * good side reported a null dereference it does not have.  The Juliet
 * CWE-476 flow 44 and 65 families are that shape.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r401-funcptr-scope} - the two callers and the two
 *       sinks in ONE translation unit (the flow 44 shape).</li>
 *   <li>{@code c476-r401-funcptr-cross-file} - the callers in one file
 *       and the sinks in another (the flow 65 shape).</li>
 * </ul>
 *
 * <p>Each cell's quiet half is the TWIN of its report half: the same
 * callers, the same sinks, the same pointers - and the one value that
 * differs.  The report half hands a NULL to the sink that does not
 * check its pointer; the quiet half hands that same caller a value
 * that is not null, so the only defect left in the program is the
 * good side's call, which has no defect at all.</p>
 */
public final class R401MatrixCases {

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

    private R401MatrixCases() { }

    /** The two sinks: one checks its pointer, one does not. */
    private static final String SINKS =
            "extern void r401_print(int value);\n"
            + "void r401_badSink(int *p) {\n"
            + "  r401_print(*p);\n"
            + "}\n"
            + "void r401_goodSink(int *p) {\n"
            + "  if (p != 0) {\n"
            + "    r401_print(*p);\n"
            + "  }\n"
            + "}\n";

    /** The two callers, each with its own local of the SAME name. */
    private static final String CALLERS =
            "extern void r401_badSink(int *p);\n"
            + "extern void r401_goodSink(int *p);\n"
            + "void r401_badPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*funcPtr)(int *) = r401_badSink;\n"
            + "  funcPtr(p);\n"
            + "}\n"
            + "void r401_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*funcPtr)(int *) = r401_goodSink;\n"
            + "  funcPtr(p);\n"
            + "}\n";

    /** The bad caller, with a value that is not null. */
    private static final String CALLERS_QUIET =
            "extern void r401_badSink(int *p);\n"
            + "extern void r401_goodSink(int *p);\n"
            + "void r401_badPath(void) {\n"
            + "  int local = 7;\n"
            + "  int *p = &local;\n"
            + "  void (*funcPtr)(int *) = r401_badSink;\n"
            + "  funcPtr(p);\n"
            + "}\n"
            + "void r401_goodPath(void) {\n"
            + "  int *p = 0;\n"
            + "  void (*funcPtr)(int *) = r401_goodSink;\n"
            + "  funcPtr(p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the two callers and the two sinks in ONE translation unit.
        out.add(cell("c476-r401-funcptr-scope", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r401unit.c", SINKS + CALLERS},
                },
                "r401_badPath",
                new String[][] {
                    {"r401unit.c", SINKS + CALLERS_QUIET},
                },
                1, 0));

        // ── the callers in one file and the sinks in another: the
        // pointer's table has to travel with the CALLER, not with the
        // program.
        out.add(cell("c476-r401-funcptr-cross-file", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r401sinks.c", SINKS},
                    {"r401callers.c", CALLERS},
                },
                "r401_badPath",
                new String[][] {
                    {"r401sinks.c", SINKS},
                    {"r401callers.c", CALLERS_QUIET},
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
