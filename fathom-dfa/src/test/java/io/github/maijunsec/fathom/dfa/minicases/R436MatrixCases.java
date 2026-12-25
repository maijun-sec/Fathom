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
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R436: the capability matrix, hundred-and-twenty-first edition - the buffer
 * that comes BACK through a return value.
 *
 * <p>A buffer does not have to be handed over as an argument - it can come
 * back through a return value:</p>
 *
 * <pre>
 *   static char *pick(void) { char buf[8]; return buf; }   // the size is HERE
 *   void f(void)            { char *p = pick();              // and read HERE
 *                              p[16] = 1; }                    // 16 into 8
 * </pre>
 *
 * <p>The reader of a capacity reads the body of ONE function, so the size of
 * a buffer that was made in another function did not travel - and the write
 * past its end was measured against nothing.  The corpus has this shape: the
 * helper that fills the buffer gives it back, and the caller writes through
 * it.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c121-r436-return-buffer-index} - the returned buffer is
 *       indexed past its end.</li>
 *   <li>{@code c121-r436-return-buffer-chain} - the buffer comes back through
 *       TWO return values: one function returns what another returned.</li>
 *   <li>{@code c121-r436-return-buffer-heap} - the returned buffer comes from
 *       the heap rather than from the stack.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is the index - inside the buffer
 * instead of past its end.</p>
 */
public final class R436MatrixCases {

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

    private R436MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The returned buffer is indexed past its end.
        out.add(cell("c121-r436-return-buffer-index", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r436returnbufferindex.c",
                        DECL
                        + "static char *r436_pick(void) { char buf[8]; return buf; }\n"
                        + "void r436_writer(void) {\n"
                        + "  char * data = r436_pick();\n"
                        + "  data[16] = 1;\n"
                        + "}\n"},
                },
                "r436_writer",
                new String[][] {
                    {"r436returnbufferindexquiet.c",
                        DECL
                        + "static char *r436_pick(void) { char buf[8]; return buf; }\n"
                        + "void r436_writer(void) {\n"
                        + "  char * data = r436_pick();\n"
                        + "  data[4] = 1;\n"
                        + "}\n"},
                },
                1, 0));

        // ── The buffer comes back through TWO return values.
        out.add(cell("c121-r436-return-buffer-chain", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r436returnbufferchain.c",
                        DECL
                        + "static char *r436_pick(void) { char buf[8]; return buf; }\n"
                        + "static char *r436_pick2(void) { return r436_pick(); }\n"
                        + "void r436_writer(void) {\n"
                        + "  char * data = r436_pick2();\n"
                        + "  data[16] = 1;\n"
                        + "}\n"},
                },
                "r436_writer",
                new String[][] {
                    {"r436returnbufferchainquiet.c",
                        DECL
                        + "static char *r436_pick(void) { char buf[8]; return buf; }\n"
                        + "static char *r436_pick2(void) { return r436_pick(); }\n"
                        + "void r436_writer(void) {\n"
                        + "  char * data = r436_pick2();\n"
                        + "  data[4] = 1;\n"
                        + "}\n"},
                },
                1, 0));

        // ── The returned buffer comes from the heap.
        out.add(cell("c121-r436-return-buffer-heap", "CWE-121",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r436returnbufferheap.c",
                        DECL
                        + "static char *r436_pick(void) {\n"
                        + "  char * buf = (char *)malloc(8);\n"
                        + "  return buf;\n"
                        + "}\n"
                        + "void r436_writer(void) {\n"
                        + "  char * data = r436_pick();\n"
                        + "  data[16] = 1;\n"
                        + "}\n"},
                },
                "r436_writer",
                new String[][] {
                    {"r436returnbufferheapquiet.c",
                        DECL
                        + "static char *r436_pick(void) {\n"
                        + "  char * buf = (char *)malloc(8);\n"
                        + "  return buf;\n"
                        + "}\n"
                        + "void r436_writer(void) {\n"
                        + "  char * data = r436_pick();\n"
                        + "  data[4] = 1;\n"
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

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[][] reportFiles, String reportFunction,
                             String[][] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
    }
}
