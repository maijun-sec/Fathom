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
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R346: the capability matrix, thirty-third edition - a release of a
 * pointer that travelled through a file-scope variable.
 *
 * <p>The shape is the Juliet CWE-761 one, with the pointer travelling
 * through a FILE-SCOPE variable instead of a parameter: the writer puts
 * a heap block into a file-scope variable, the sink reads the pointer
 * out of it, ADVANCES it, and releases it.  The block is released at an
 * offset - CWE-761 - and the Juliet flows 45 and 68 were silent.</p>
 *
 * <p>Nothing was missing on the IR side: the write of the block into
 * the variable is an ordinary assignment, the read out of it is an
 * ordinary assignment, and the advance is the same arithmetic the
 * parameter shape uses.  What was missing was a QUESTION: the release
 * of a value that came out of a file-scope variable was judged for its
 * ALLOCATOR and never for its POSITION inside the buffer.  The kind
 * question and the offset question are two questions, and the first one
 * not firing is no reason for the second one not to be asked.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r346-global-pointer-advanced} - the sink advances
 *       the pointer it read out of the file-scope variable;</li>
 *   <li>{@code c761-r346-global-pointer-advanced-cross-file} - the
 *       same, with the writer in another translation unit;</li>
 *   <li>{@code c761-r346-global-pointer-walked-with-an-index} - the
 *       Juliet good side: the buffer is walked with an INDEX, so the
 *       pointer is still at the start of the buffer.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, with the one thing that decides the verdict changed - the
 * advance removed, the advance moved to another file, or the pointer
 * replaced by an index.</p>
 */
public final class R346MatrixCases {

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
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount) { }

    private R346MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /** The writer: it puts a heap block into the file-scope variable. */
    private static final String WRITER =
            "void writer(void) {\n"
            + "  char *data = (char *)malloc(100);\n"
            + "  g = data;\n"
            + "  sink();\n"
            + "}\n";

    /** The sink: it reads the pointer out and advances it. */
    private static final String SINK_ADVANCED =
            "void sink(void) {\n"
            + "  char *p = g;\n"
            + "  p = p + 1;\n"
            + "  free(p);\n"
            + "}\n";

    /** The sink: it reads the pointer out and releases it where it is. */
    private static final String SINK_PLAIN =
            "void sink(void) {\n"
            + "  char *p = g;\n"
            + "  free(p);\n"
            + "}\n";

    /** The Juliet good side: an index walks the buffer, the pointer does not. */
    private static final String SINK_INDEX =
            "void sink(void) {\n"
            + "  char *p = g;\n"
            + "  for (int i = 0; p[i] != '\\0'; i++) {\n"
            + "    break;\n"
            + "  }\n"
            + "  free(p);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The sink advances the pointer it read out of the file-scope
        // variable: the release is at an offset of the block the
        // variable holds.  The quiet twin is the same sink without the
        // advance.
        out.add(cell("c761-r346-global-pointer-advanced",
                "CWE-761", FreeNonHeapChecker.class,
                unit("mini.c", "static char *g;\n" + DECL + WRITER + SINK_ADVANCED),
                "sink",
                unit("mini.c", "static char *g;\n" + DECL + WRITER + SINK_PLAIN),
                1, 0));

        // The same, with the writer in another translation unit: the
        // variable has external linkage, so it is one object for the
        // whole program, and the two units have to meet across the
        // file boundary.
        out.add(cell("c761-r346-global-pointer-advanced-cross-file",
                "CWE-761", FreeNonHeapChecker.class,
                unit("writer.c", "extern char *g;\n" + DECL + WRITER,
                     "sink.c", "extern char *g;\n" + DECL + SINK_ADVANCED),
                "sink",
                unit("writer.c", "extern char *g;\n" + DECL + WRITER,
                     "sink.c", "extern char *g;\n" + DECL + SINK_PLAIN),
                1, 0));

        // The Juliet good side: the buffer is walked with an INDEX, so
        // the pointer is still at the start of the buffer and its
        // release is legal.
        out.add(cell("c761-r346-global-pointer-walked-with-an-index",
                "CWE-761", FreeNonHeapChecker.class,
                unit("mini.c", "static char *g;\n" + DECL + WRITER + SINK_ADVANCED),
                "sink",
                unit("mini.c", "static char *g;\n" + DECL + WRITER + SINK_INDEX),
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
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * Every cell, with the count it would have to have set to zero.
     *
     * <p>The measurement probe runs these and prints what the engine
     * actually produces, so the numbers in {@link #all()} are measured
     * rather than guessed.</p>
     */
    public static List<MiniCase> probeCases() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
     */
    private static String[] unit(String... parts) {
        return parts;
    }

    /** Splits the flat list into the name/source pairs the builder takes. */
    private static String[][] filesOf(String[] flat) {
        String[][] out = new String[flat.length / 2][];
        for (int i = 0; i < out.length; i++) {
            out[i] = new String[] {flat[2 * i], flat[2 * i + 1]};
        }
        return out;
    }
}
