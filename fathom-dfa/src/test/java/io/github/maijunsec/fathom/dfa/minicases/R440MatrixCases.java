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
 * R440: the capability matrix, hundred-and-twenty-fifth edition - the
 * use that reaches into a released object through an address.
 *
 * <p>A use of a released block does not have to name the pointer.  The
 * address of a place inside the block - {@code &data[0]}, {@code
 * &data->field} - is a use of the block too, and the operand the IR
 * carries for it is the address, not the pointer.  The use-after-free
 * checker read the variable operands only, so the whole family of
 * flows that hands an element to a sink was silent - and the Juliet
 * families that do exactly that ({@code malloc_free_struct},
 * {@code new_delete_array_struct}) reported nothing, while their
 * non-array twins, which hand the pointer itself, reported all
 * along.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c416-r440-address-element} - the address of an element
 *       of the released block is used.  The quiet half is the same code
 *       without the release.</li>
 *   <li>{@code c416-r440-address-field} - the address of a field of the
 *       released block is used.  The quiet half is the address of the
 *       pointer's OWN slot: that slot is not a place inside the
 *       block, and it survives the release.</li>
 *   <li>{@code c416-r440-address-carried} - the address was carried by
 *       a variable and the variable is used.  The quiet half gives the
 *       pointer a new value after the release, so the address reaches
 *       a block that is alive.</li>
 * </ul>
 */
public final class R440MatrixCases {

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

    private R440MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n"
            + "extern void useStruct(char *p);\n"
            + "extern void useField(int *p);\n"
            + "extern void useSlot(char **p);\n"
            + "struct R440S { int a; };\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The address of an element of the released block is used.
        out.add(cell("c416-r440-address-element", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r440addresselement.c",
                        DECL
                        + "void r440_writer(void) {\n"
                        + "  char * p = (char *)malloc(100);\n"
                        + "  free(p);\n"
                        + "  useStruct(&p[0]);\n"
                        + "}\n"},
                },
                "r440_writer",
                new String[][] {
                    {"r440addresselementquiet.c",
                        DECL
                        + "void r440_writer(void) {\n"
                        + "  char * p = (char *)malloc(100);\n"
                        + "  useStruct(&p[0]);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The address of a field of the released block is used; the
        //    quiet twin is the address of the pointer's OWN slot.
        out.add(cell("c416-r440-address-field", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r440addressfield.c",
                        DECL
                        + "void r440_writer(void) {\n"
                        + "  struct R440S * p = (struct R440S *)malloc(8);\n"
                        + "  free(p);\n"
                        + "  useField(&p->a);\n"
                        + "}\n"},
                },
                "r440_writer",
                new String[][] {
                    {"r440addressfieldquiet.c",
                        DECL
                        + "void r440_writer(void) {\n"
                        + "  char * p = (char *)malloc(100);\n"
                        + "  free(p);\n"
                        + "  useSlot(&p);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The address was carried by a variable, and the variable is
        //    used.  The quiet twin gives the pointer a new value.
        out.add(cell("c416-r440-address-carried", "CWE-416",
                UseAfterFreeChecker.class,
                new String[][] {
                    {"r440addresscarried.c",
                        DECL
                        + "void r440_writer(void) {\n"
                        + "  char * p = (char *)malloc(100);\n"
                        + "  free(p);\n"
                        + "  char * q = &p[0];\n"
                        + "  useStruct(q);\n"
                        + "}\n"},
                },
                "r440_writer",
                new String[][] {
                    {"r440addresscarriedquiet.c",
                        DECL
                        + "void r440_writer(void) {\n"
                        + "  char * p = (char *)malloc(100);\n"
                        + "  free(p);\n"
                        + "  p = (char *)malloc(100);\n"
                        + "  char * q = &p[0];\n"
                        + "  useStruct(q);\n"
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
