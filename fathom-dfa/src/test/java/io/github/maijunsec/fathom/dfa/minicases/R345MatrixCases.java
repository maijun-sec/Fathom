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
 * R345: the capability matrix, thirty-second edition - a release of a
 * pointer that is not at the start of the buffer.
 *
 * <p>The shape is the Juliet CWE-761 one: a caller owns a heap block and
 * hands its ADDRESS over, the callee reads the pointer out of that
 * address, ADVANCES it, and releases it.  The block is released at an
 * offset - CWE-761 - and the Juliet flows 63, 64, 66, 67, 72, 73 and 74
 * were all silent.</p>
 *
 * <p>Two facts had to meet, and neither of them was there:</p>
 *
 * <ul>
 *   <li>the ORIGIN of the advanced pointer: the arithmetic leaves a
 *       temporary behind, and the variable that took it had no origin
 *       at all - the reader of a parameter's origin stopped before the
 *       arithmetic;</li>
 *   <li>the OFFSET question: the release of a value read out of a
 *       parameter was judged for its ALLOCATOR and never for its
 *       position inside the buffer.  The kind question and the offset
 *       question are two questions, and the first one not firing is no
 *       reason for the second one not to be asked.</li>
 * </ul>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r345-advanced-pointer-read-from-parameter} - the
 *       callee advances the pointer it read out of the parameter;</li>
 *   <li>{@code c761-r345-advanced-pointer-cross-file} - the same, with
 *       the callee in another translation unit;</li>
 *   <li>{@code c761-r345-advanced-pointer-in-a-loop} - the Juliet shape:
 *       the pointer walks the buffer in a loop, and the good twin walks
 *       it with an index;</li>
 *   <li>{@code c761-r345-advance-by-zero} - the guard: an advance by a
 *       KNOWN zero is not an advance, so the pointer is still at the
 *       start of the buffer and its release is legal.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, with the one thing that decides the verdict changed - the
 * advance removed, the advance moved to another file, the pointer
 * replaced by an index, or the step changed to zero.</p>
 */
public final class R345MatrixCases {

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

    private R345MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /** The caller: it owns a heap block and hands its address over. */
    private static final String CALLER =
            "void caller(void) {\n"
            + "  char *data = (char *)malloc(100);\n"
            + "  sink(&data);\n"
            + "}\n";

    /** The sink: it reads the pointer out and advances it. */
    private static final String SINK_ADVANCED =
            "static void sink(char **pp) {\n"
            + "  char *p = *pp;\n"
            + "  p = p + 1;\n"
            + "  free(p);\n"
            + "}\n";

    /** The sink: it reads the pointer out and releases it where it is. */
    private static final String SINK_PLAIN =
            "static void sink(char **pp) {\n"
            + "  char *p = *pp;\n"
            + "  free(p);\n"
            + "}\n";

    /** The sink: it advances the pointer by a KNOWN zero - no advance. */
    private static final String SINK_ZERO =
            "static void sink(char **pp) {\n"
            + "  char *p = *pp;\n"
            + "  p = p + 0;\n"
            + "  free(p);\n"
            + "}\n";

    /** The Juliet shape: the pointer itself walks the buffer. */
    private static final String SINK_LOOP =
            "static void sink(char **pp) {\n"
            + "  char *p = *pp;\n"
            + "  for (; *p != '\\0'; p++) {\n"
            + "    break;\n"
            + "  }\n"
            + "  free(p);\n"
            + "}\n";

    /** The Juliet good side: an index walks the buffer, the pointer does not. */
    private static final String SINK_INDEX =
            "static void sink(char **pp) {\n"
            + "  char *p = *pp;\n"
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

        // The callee advances the pointer it read out of the parameter:
        // the release is at an offset of the caller's block.  The
        // quiet twin is the same sink without the advance.
        out.add(cell("c761-r345-advanced-pointer-read-from-parameter",
                "CWE-761", FreeNonHeapChecker.class,
                unit("mini.cpp", DECL + SINK_ADVANCED + CALLER),
                "sink",
                unit("mini.cpp", DECL + SINK_PLAIN + CALLER),
                1, 0));

        // The same, with the callee in another translation unit: the
        // caller and the callee have to meet across the file
        // boundary.
        out.add(cell("c761-r345-advanced-pointer-cross-file", "CWE-761",
                FreeNonHeapChecker.class,
                unit("caller.cpp", DECL + CALLER,
                     "sink.cpp", DECL + SINK_ADVANCED),
                "sink",
                unit("caller.cpp", DECL + CALLER,
                     "sink.cpp", DECL + SINK_PLAIN),
                1, 0));

        // The Juliet shape: the pointer walks the buffer in a loop, so
        // the release is at an offset.  The quiet twin walks the buffer
        // with an index, and the pointer is still at the start.
        out.add(cell("c761-r345-advanced-pointer-in-a-loop", "CWE-761",
                FreeNonHeapChecker.class,
                unit("mini.cpp", DECL + SINK_LOOP + CALLER),
                "sink",
                unit("mini.cpp", DECL + SINK_INDEX + CALLER),
                1, 0));

        // The guard: an advance by a KNOWN zero is not an advance.  The
        // pointer is still at the start of the buffer, so the release
        // is legal - and the reporting half is the same code with a
        // step of one.
        out.add(cell("c761-r345-advance-by-zero", "CWE-761",
                FreeNonHeapChecker.class,
                unit("mini.cpp", DECL + SINK_ADVANCED + CALLER),
                "sink",
                unit("mini.cpp", DECL + SINK_ZERO + CALLER),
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
