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
 * R442: the capability matrix, hundred-and-twenty-seventh edition - the
 * callee's use of the read-out value is an ADDRESS.
 *
 * <p>R441 taught the checker to ask the callee whether it <em>uses</em>
 * the pointer it reads out of the slot it was handed.  The use it
 * recognised was the pointer <em>value</em>.  But a callee can also use
 * the value through an address: {@code useStruct(&d[0])} hands the
 * callee a pointer <em>into</em> the block, and that touches the block
 * just as much as passing the pointer does.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c416-r442-address-element} - the callee addresses an
 *       element of the block.  The quiet half is the address of the
 *       pointer's OWN slot, which is not a place inside the block and
 *       survives the release - the same discriminator R440 used.</li>
 *   <li>{@code c416-r442-address-field} - the callee addresses a field
 *       of the block; the quiet half is the same hand-over without the
 *       release.</li>
 *   <li>{@code c416-r442-address-copy} - the read-out value is copied
 *       into another variable and addressed there, and the quiet half
 *       gives the variable a NEW value first, so the address no longer
 *       reaches the read-out value.</li>
 *   <li>{@code c416-r442-address-carried} - the address is carried by a
 *       variable of its own; the quiet half carries the address of the
 *       pointer's OWN slot.</li>
 * </ul>
 */
public final class R442MatrixCases {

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

    private R442MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern void useStruct(char *p);\n"
            + "extern void useSlot(char **p);\n"
            + "extern void useField(int *p);\n"
            + "extern char *r442_other;\n"
            + "struct R442S { int a; };\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The callee addresses an element of the block; the quiet
        //    twin addresses the pointer's OWN slot.
        out.add(cell("c416-r442-address-element", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r442addresselementwriter.c",
                        DECL
                        + "void r442_sink(char **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addresselementcallee.c",
                        "extern void useStruct(char *p);\n"
                        + "void r442_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  useStruct(&d[0]);\n"
                        + "}\n"},
                },
                "r442_writer",
                new String[][] {
                    {"r442addresselementslotwriter.c",
                        DECL
                        + "void r442_sink(char **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addresselementslotcallee.c",
                        "extern void useSlot(char **p);\n"
                        + "void r442_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  useSlot(&d);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The callee addresses a field of the block; the quiet twin
        //    is the same hand-over without the release.
        out.add(cell("c416-r442-address-field", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r442addressfieldwriter.c",
                        DECL
                        + "void r442_sink(struct R442S **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  struct R442S * data = (struct R442S *)malloc(8);\n"
                        + "  free(data);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addressfieldcallee.c",
                        "extern void useField(int *p);\n"
                        + "void r442_sink(struct R442S **p) {\n"
                        + "  struct R442S * d = *p;\n"
                        + "  useField(&d->a);\n"
                        + "}\n"},
                },
                "r442_writer",
                new String[][] {
                    {"r442addressfieldlivewriter.c",
                        DECL
                        + "void r442_sink(struct R442S **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  struct R442S * data = (struct R442S *)malloc(8);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addressfieldlivecallee.c",
                        "extern void useField(int *p);\n"
                        + "void r442_sink(struct R442S **p) {\n"
                        + "  struct R442S * d = *p;\n"
                        + "  useField(&d->a);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The read-out value is copied and addressed there; the quiet
        //    twin gives the variable a NEW value, so the address no
        //    longer reaches the read-out value.
        out.add(cell("c416-r442-address-copy", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r442addresscopywriter.c",
                        DECL
                        + "void r442_sink(char **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addresscopycallee.c",
                        "extern void useStruct(char *p);\n"
                        + "void r442_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  char * e = d;\n"
                        + "  useStruct(&e[0]);\n"
                        + "}\n"},
                },
                "r442_writer",
                new String[][] {
                    {"r442addressreassignwriter.c",
                        DECL
                        + "void r442_sink(char **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addressreassigncallee.c",
                        "extern void useStruct(char *p);\n"
                        + "extern char *r442_other;\n"
                        + "void r442_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  d = r442_other;\n"
                        + "  useStruct(&d[0]);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The address is carried by a variable; the quiet twin
        //    carries the address of the pointer's OWN slot.
        out.add(cell("c416-r442-address-carried", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r442addresscarriedwriter.c",
                        DECL
                        + "void r442_sink(char **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addresscarriedcallee.c",
                        "extern void useStruct(char *p);\n"
                        + "void r442_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  char * q = &d[0];\n"
                        + "  useStruct(q);\n"
                        + "}\n"},
                },
                "r442_writer",
                new String[][] {
                    {"r442addresscarriedslotwriter.c",
                        DECL
                        + "void r442_sink(char **p);\n"
                        + "void r442_writer(void) {\n"
                        + "  char * data = (char *)malloc(100);\n"
                        + "  free(data);\n"
                        + "  r442_sink(&data);\n"
                        + "}\n"},
                    {"r442addresscarriedslotcallee.c",
                        "extern void useSlot(char **p);\n"
                        + "void r442_sink(char **p) {\n"
                        + "  char * d = *p;\n"
                        + "  char ** q = &d;\n"
                        + "  useSlot(q);\n"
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
