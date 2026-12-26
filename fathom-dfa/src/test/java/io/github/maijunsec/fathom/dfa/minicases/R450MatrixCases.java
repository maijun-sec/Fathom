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
 * R450: the capability matrix, hundred-and-thirty-sixth edition - an
 * ARRAY SLOT exists from the first instruction, its STORAGE does not.
 *
 * <p>An array local lowers to a stack slot:</p>
 *
 * <pre>
 *   int a[10];          -&gt;  a_0 = alloca int[10], a
 *   printIntLine(a[i]); -&gt;  gep_0 = gep a_1, i_1
 *                           load_0 = *(gep_0)
 * </pre>
 *
 * <p>The value that comes out of the load lives in the slot's storage,
 * and the storage holds nothing until something stores into it.  Before
 * this round the read was never questioned: the load has no value of its
 * own, and the slot's name was in the initialisation table because an
 * {@code Alloca} is one.</p>
 *
 * <p>The cells of the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r450-array-slot} - the scalar shape: an array local
 *       read through an index;</li>
 *   <li>{@code c457-r450-array-through-pointer} - the shape the Juliet
 *       corpus uses: the array's ADDRESS is copied into a pointer and the
 *       pointer is what is read through;</li>
 *   <li>{@code c457-r450-struct-array-slot} - the aggregate shape: the
 *       field of an array element.  This one was already green before the
 *       round - it pins that the new array mechanism does not report the
 *       aggregate shape a SECOND time.</li>
 * </ul>
 *
 * <p>And the guards pin the ways the storage IS defined even though no
 * store is visible next to the read: a STATIC array is zero-initialised,
 * a callee may have WRITTEN THROUGH the array, and an initialiser list
 * writes the whole array at once.</p>
 */
public final class R450MatrixCases {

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

    private R450MatrixCases() { }

    /** The C struct of the cells. */
    private static final String STRUCT_DECL =
            "struct TwoInts { int intOne; int intTwo; };\n"
            + "extern void use(int v);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The scalar shape: an array local read through an index, and
        //    nothing written into it.
        out.add(cell("c457-r450-array-slot", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r450array.c",
                        "extern void use(int v);\n"
                        + "void r450_array(void) {\n"
                        + "  int data[10];\n"
                        + "  use(data[0]);\n"
                        + "}\n"},
                },
                "r450_array",
                new String[][] {
                    {"r450arrayquiet.c",
                        "extern void use(int v);\n"
                        + "void r450_array(void) {\n"
                        + "  int data[10];\n"
                        + "  data[0] = 1;\n"
                        + "  use(data[0]);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The corpus shape: the array's ADDRESS is copied into a
        //    pointer, and the pointer is what is read through.  The read
        //    and the write are the same shape - only the write is
        //    missing in the bad one.
        out.add(cell("c457-r450-array-through-pointer", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r450arrayptr.c",
                        "extern void use(int v);\n"
                        + "void r450_array_ptr(void) {\n"
                        + "  int *data;\n"
                        + "  int dataUninitArray[10];\n"
                        + "  data = dataUninitArray;\n"
                        + "  use(data[0]);\n"
                        + "}\n"},
                },
                "r450_array_ptr",
                new String[][] {
                    {"r450arrayptrquiet.c",
                        "extern void use(int v);\n"
                        + "void r450_array_ptr(void) {\n"
                        + "  int *data;\n"
                        + "  int dataUninitArray[10];\n"
                        + "  data = dataUninitArray;\n"
                        + "  data[0] = 1;\n"
                        + "  use(data[0]);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The aggregate shape: the field of an array element.  This one
        //    was already green before the round (R449's field check
        //    reports it): it pins that the new array mechanism does not
        //    report the aggregate shape a SECOND time.
        out.add(cell("c457-r450-struct-array-slot", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r450sarray.c",
                        STRUCT_DECL
                        + "void r450_sarray(void) {\n"
                        + "  struct TwoInts data[10];\n"
                        + "  use(data[0].intOne);\n"
                        + "}\n"},
                },
                "r450_sarray",
                new String[][] {
                    {"r450sarrayquiet.c",
                        STRUCT_DECL
                        + "void r450_sarray(void) {\n"
                        + "  struct TwoInts data[10];\n"
                        + "  data[0].intOne = 1;\n"
                        + "  use(data[0].intOne);\n"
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
     * The guards of the round: shapes whose storage IS defined even though
     * no store is visible next to the read.
     *
     * <ul>
     *   <li>a STATIC array - it is zero-initialised before the program
     *       starts;</li>
     *   <li>the array's ADDRESS reached a callee - the callee may have
     *       written the storage, and this function cannot say so;</li>
     *   <li>an initialiser list - it writes the whole array at once;</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r450-static-array",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r450static.c",
                        "extern void use(int v);\n"
                        + "void r450_static(void) {\n"
                        + "  static int data[10];\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r450-write-through-pointer",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r450writethrough.c",
                        "extern void fill(int *p);\n"
                        + "extern void use(int v);\n"
                        + "void r450_writethrough(void) {\n"
                        + "  int data[10];\n"
                        + "  fill(data);\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r450-write-through-address",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r450writethroughaddr.c",
                        "extern void fill(int *p);\n"
                        + "extern void use(int v);\n"
                        + "void r450_writethrough_addr(void) {\n"
                        + "  int data[10];\n"
                        + "  fill(&data[0]);\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r450-initializer-list",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r450initlist.c",
                        "extern void use(int v);\n"
                        + "void r450_initlist(void) {\n"
                        + "  int data[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r450-string-initializer",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r450strinit.c",
                        "extern void use(int v);\n"
                        + "void r450_strinit(void) {\n"
                        + "  char data[10] = \"hello\";\n"
                        + "  use(data[0]);\n"
                        + "}\n")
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
