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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker;

/**
 * R455: the capability matrix, hundred-and-forty-first edition - the stack
 * allocator is an allocation.
 *
 * <p>R453 made the OBJECT-level criterion an interval: a write into element
 * 3 does not define element 7.  The interval only reaches the objects the
 * checker knows to be objects with their OWN storage - a stack array slot
 * and a heap block.  The stack allocator was in neither: its result was
 * neither one of them, so the block behind an {@code alloca} was judged by
 * the older BOOLEAN criterion ("was the block written into at all"), and a
 * block whose first half was written and whose whole length was read was
 * taken to be initialised:</p>
 *
 * <pre>
 *   data = (int *)ALLOCA(10 * sizeof(int));
 *   for (i = 0; i &lt; 5; i++) data[i] = i;    // writes the elements 0..4
 *   for (i = 0; i &lt; 10; i++) use(data[i]);  // reads the elements 0..9
 * </pre>
 *
 * <p>Two facts make the stack allocator an allocation, and they are the two
 * the heap one already had: its RESULT is a defined pointer (so a read of
 * an element of the block is not a read of an uninitialised ADDRESS), and
 * the block behind it is UNINITIALISED storage (so the read is a read of an
 * uninitialised VALUE until something writes into the element).</p>
 *
 * <p>The cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r455-alloca-partial-init} - the POSIX spelling of the
 *       stack allocator.</li>
 *   <li>{@code c457-r455-alloca-macro-partial-init} - the MACRO spelling
 *       (the Windows {@code ALLOCA}, which is what a header defines), which
 *       is a NAME the front end keeps.</li>
 *   <li>{@code c457-r455-alloca-no-init} - the block is never written at
 *       all: the finding has to stay (it moves from the load to the call,
 *       because the address of the element is defined and the VALUE behind
 *       it is not).</li>
 * </ul>
 *
 * <p>The guards pin the ways the answer is NOT a finding: the write's
 * element is not identifiable (it may have covered everything), the READ's
 * element is not identifiable (the comparison is not made), the write
 * covered every element, and the index is a CONSTANT (a constant index is
 * not a bound the reader can use, so the comparison stays permissive).</p>
 */
public final class R455MatrixCases {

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

    private R455MatrixCases() { }

    /** The declarations every case of the round shares. */
    private static final String DECL =
            "extern void use(int v);\n"
            + "extern void *alloca(unsigned long size);\n"
            + "extern void *ALLOCA(unsigned long size);\n";

    /**
     * The stack block, written on its first half only.
     *
     * @param alloc the spelling of the stack allocator
     * @param name  the name of the function
     * @return the source of the shape
     */
    private static String partial(String alloc, String name) {
        return DECL
                + "void " + name + "(void) {\n"
                + "  int *data;\n"
                + "  int i;\n"
                + "  data = (int *)" + alloc + "(40);\n"
                + "  for (i = 0; i < 5; i++) { data[i] = i; }\n"
                + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                + "}\n";
    }

    /**
     * The stack block, written on every element.
     *
     * @param alloc the spelling of the stack allocator
     * @param name  the name of the function
     * @return the source of the shape
     */
    private static String full(String alloc, String name) {
        return DECL
                + "void " + name + "(void) {\n"
                + "  int *data;\n"
                + "  int i;\n"
                + "  data = (int *)" + alloc + "(40);\n"
                + "  for (i = 0; i < 10; i++) { data[i] = i; }\n"
                + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                + "}\n";
    }

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The shape: a stack block whose first half is written and whose
        //    whole length is read - the POSIX spelling of the allocator.
        out.add(cell("c457-r455-alloca-partial-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r455allocapartial.c", partial("alloca", "r455_alloca_partial")},
                },
                "r455_alloca_partial",
                new String[][] {
                    {"r455allocapartialquiet.c", full("alloca", "r455_alloca_partial")},
                },
                1, 0));

        // ── The same shape with the MACRO spelling - the name a header
        //    defines, and the name the front end keeps.
        out.add(cell("c457-r455-alloca-macro-partial-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r455allocamacropartial.c",
                        partial("ALLOCA", "r455_alloca_macro_partial")},
                },
                "r455_alloca_macro_partial",
                new String[][] {
                    {"r455allocamacropartialquiet.c",
                        full("ALLOCA", "r455_alloca_macro_partial")},
                },
                1, 0));

        // ── The block is never written at all.  The finding has to stay:
        //    it moves from the load to the call, because the ADDRESS of the
        //    element is defined and the VALUE behind it is not.
        out.add(cell("c457-r455-alloca-no-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r455allocanoinit.c",
                        DECL
                        + "void r455_alloca_no_init(void) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = (int *)ALLOCA(40);\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                        + "}\n"},
                },
                "r455_alloca_no_init",
                new String[][] {
                    {"r455allocanoinitquiet.c",
                        full("ALLOCA", "r455_alloca_no_init")},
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
     * The guards of the round: shapes whose answer is NOT a finding.
     *
     * <ul>
     *   <li>the WRITE's element is not identifiable - it may have covered
     *       every element, so nothing can be said about the elements it
     *       missed;</li>
     *   <li>the READ's element is not identifiable - the comparison
     *       between the read and the writes is not made at all;</li>
     *   <li>the write covered every element - there is no gap;</li>
     *   <li>the index is a CONSTANT - a constant is not a bound the
     *       reader can use, so the comparison stays permissive.</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r455-alloca-unknown-write-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r455unknownwrite.c",
                        DECL
                        + "void r455_unknown_write(int k) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = (int *)ALLOCA(40);\n"
                        + "  data[k] = 1;\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r455-alloca-unknown-read-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r455unknownread.c",
                        DECL
                        + "void r455_unknown_read(int k) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = (int *)ALLOCA(40);\n"
                        + "  for (i = 0; i < 5; i++) { data[i] = i; }\n"
                        + "  use(data[k]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r455-alloca-full-write",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r455fullwrite.c",
                        full("ALLOCA", "r455_full_write"))
                .build());
        out.add(MiniCase.builder("c457-r455-alloca-constant-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r455constantindex.c",
                        DECL
                        + "void r455_constant_index(void) {\n"
                        + "  int *data;\n"
                        + "  data = (int *)ALLOCA(40);\n"
                        + "  data[0] = 1;\n"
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
