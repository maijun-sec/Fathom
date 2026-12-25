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
 * R441: the capability matrix, hundred-and-twenty-sixth edition - the
 * slot of a released pointer handed over to a callee.
 *
 * <p>A caller that hands over the ADDRESS of its own pointer variable
 * ({@code badSink(&data)}) does not hand over the pointer: it hands
 * over a slot, and the callee reads the pointer out of that slot.  The
 * slot survives the release of the block it named, so the hand-over on
 * its own is not a defect - the defect is the USE of what the slot
 * holds, and the use happens in the callee.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c416-r441-slot-handover} - the caller releases the
 *       pointer and hands the slot to a callee that reads it and uses
 *       it.  The quiet half is the same code without the release, and
 *       the two halves live in two files, like the Juliet shape.</li>
 *   <li>{@code c416-r441-slot-unused} - the quiet half is a callee that
 *       reads the slot and stops there: it never touches the block, so
 *       handing over a released pointer to it is not a defect.</li>
 *   <li>{@code c416-r441-slot-void} - the same hand-over with a
 *       {@code void *} in between: the callee casts the argument
 *       before it reads through it.</li>
 * </ul>
 */
public final class R441MatrixCases {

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

    private R441MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern void use(char *p);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The caller releases the pointer and hands the slot to a
        //    callee that reads it and uses it.
        out.add(cell("c416-r441-slot-handover", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r441slothandoverwriter.c",
                        DECL
                        + "void r441_sink(char **p);\n"
                        + "void r441_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r441_sink(&data);\n"
                        + "}\n"},
                    {"r441slothandovercallee.c",
                        "extern void use(char *p);\n"
                        + "void r441_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  use(d);\n"
                        + "}\n"},
                },
                "r441_writer",
                new String[][] {
                    {"r441slothandoverwriterquiet.c",
                        DECL
                        + "void r441_sink(char **p);\n"
                        + "void r441_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  r441_sink(&data);\n"
                        + "}\n"},
                    {"r441slothandovercalleequiet.c",
                        "extern void use(char *p);\n"
                        + "void r441_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  use(d);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The callee reads the slot and stops there: it never touches
        //    the block, so the hand-over is not a defect.
        out.add(cell("c416-r441-slot-unused", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r441slotunused.c",
                        DECL
                        + "static void r441_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  use(d);\n"
                        + "}\n"
                        + "void r441_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r441_sink(&data);\n"
                        + "}\n"},
                },
                "r441_writer",
                new String[][] {
                    {"r441slotunusedquiet.c",
                        DECL
                        + "static void r441_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "}\n"
                        + "void r441_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r441_sink(&data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── A void * in between: the callee casts the argument before
        //    it reads through it.
        out.add(cell("c416-r441-slot-void", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r441slotvoidwriter.c",
                        DECL
                        + "void r441_sink(void *v);\n"
                        + "void r441_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r441_sink(&data);\n"
                        + "}\n"},
                    {"r441slotvoidcallee.c",
                        "extern void use(char *p);\n"
                        + "void r441_sink(void *v) {\n"
                        + "  char ** p = (char **)v;\n"
                        + "  char * d = *p;\n"
                        + "  use(d);\n"
                        + "}\n"},
                },
                "r441_writer",
                new String[][] {
                    {"r441slotvoidwriterquiet.c",
                        DECL
                        + "void r441_sink(void *v);\n"
                        + "void r441_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  r441_sink(&data);\n"
                        + "}\n"},
                    {"r441slotvoidcallequiet.c",
                        "extern void use(char *p);\n"
                        + "void r441_sink(void *v) {\n"
                        + "  char ** p = (char **)v;\n"
                        + "  char * d = *p;\n"
                        + "  use(d);\n"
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
