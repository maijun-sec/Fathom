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
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;

/**
 * R438: the capability matrix, hundred-and-twenty-third edition - the free
 * that happens two frames deep.
 *
 * <p>R269's summary of "which parameters does this callee free" was one
 * frame deep: it scanned the callee's <em>own</em> body for a
 * {@code Free} instruction or a {@code free(...)} call.  A chain like
 * {@code caller -> release -> drop -> free} therefore produced an empty
 * summary for {@code release}, and the caller's use of the pointer after
 * {@code release(p)} was never a use after free.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c416-r438-two-frames} - the free is two frames deep.</li>
 *   <li>{@code c416-r438-three-frames} - the free is three frames deep; the
 *       closure is a fixed point, not a two-hop shortcut.</li>
 *   <li>{@code c416-r438-second-position} - the free travels through the
 *       SECOND argument position, so the hand-over has to be matched by
 *       position and not by "the callee frees something".</li>
 * </ul>
 *
 * <p>Each cell's quiet half is the TWIN of its report half: the same code,
 * and the one thing that differs is that the pointer is not used after the
 * release - or, in the third cell, that the pointer that reaches the free
 * is not the caller's pointer.</p>
 */
public final class R438MatrixCases {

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

    private R438MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern void use(char *p);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The free is two frames deep.
        out.add(cell("c416-r438-two-frames", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r438twoframes.c",
                        DECL
                        + "static void r438_drop(char *p) { free(p); }\n"
                        + "static void r438_release(char *p) { r438_drop(p); }\n"
                        + "void r438_writer(void) {\n"
                        + "  char * p = (char *)malloc(10);\n"
                        + "  r438_release(p);\n"
                        + "  use(p);\n"
                        + "}\n"},
                },
                "r438_writer",
                new String[][] {
                    {"r438twoframesquiet.c",
                        DECL
                        + "static void r438_drop(char *p) { free(p); }\n"
                        + "static void r438_release(char *p) { r438_drop(p); }\n"
                        + "void r438_writer(void) {\n"
                        + "  char * p = (char *)malloc(10);\n"
                        + "  r438_release(p);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The free is three frames deep.
        out.add(cell("c416-r438-three-frames", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r438threeframes.c",
                        DECL
                        + "static void r438_drop(char *p) { free(p); }\n"
                        + "static void r438_release(char *p) { r438_drop(p); }\n"
                        + "static void r438_dispose(char *p) { r438_release(p); }\n"
                        + "void r438_writer(void) {\n"
                        + "  char * p = (char *)malloc(10);\n"
                        + "  r438_dispose(p);\n"
                        + "  use(p);\n"
                        + "}\n"},
                },
                "r438_writer",
                new String[][] {
                    {"r438threeframesquiet.c",
                        DECL
                        + "static void r438_drop(char *p) { free(p); }\n"
                        + "static void r438_release(char *p) { r438_drop(p); }\n"
                        + "static void r438_dispose(char *p) { r438_release(p); }\n"
                        + "void r438_writer(void) {\n"
                        + "  char * p = (char *)malloc(10);\n"
                        + "  r438_dispose(p);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The free travels through the SECOND argument position.
        out.add(cell("c416-r438-second-position", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r438secondposition.c",
                        DECL
                        + "static void r438_drop(char *keep, char *p) { free(p); }\n"
                        + "static void r438_release(char *p) { r438_drop(0, p); }\n"
                        + "void r438_writer(void) {\n"
                        + "  char * p = (char *)malloc(10);\n"
                        + "  r438_release(p);\n"
                        + "  use(p);\n"
                        + "}\n"},
                },
                "r438_writer",
                new String[][] {
                    {"r438secondpositionquiet.c",
                        DECL
                        + "static void r438_drop(char *keep, char *p) { free(p); }\n"
                        + "static void r438_release(char *p) {\n"
                        + "  char * other = (char *)malloc(4);\n"
                        + "  r438_drop(0, other);\n"
                        + "}\n"
                        + "void r438_writer(void) {\n"
                        + "  char * p = (char *)malloc(10);\n"
                        + "  r438_release(p);\n"
                        + "  use(p);\n"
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
                    .message("PointerUse reached Freed")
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
