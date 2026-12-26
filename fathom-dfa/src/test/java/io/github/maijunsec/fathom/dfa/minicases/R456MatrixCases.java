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
 * R456: the capability matrix, hundred-and-forty-second edition - the C++
 * {@code new} is an allocation too, but only some of them.
 *
 * <p>R453 made the OBJECT-level criterion an interval and R454 made the
 * FIELD-level one an interval.  The interval only reaches the objects the
 * checker knows to be objects with their OWN storage - a stack array slot,
 * a heap block, and (since R455) the block behind a stack allocator.  The
 * C++ {@code new} was in none of them: it lowers to an {@code Alloc}
 * instruction, which is neither a stack slot nor a call, so the block
 * behind it was judged by the older BOOLEAN criterion ("was the block
 * written into at all"), and a block whose first half was written and
 * whose whole length was read was taken to be initialised:</p>
 *
 * <pre>
 *   int *data = new int[10];      // default-initialised: the ints are garbage
 *   for (i = 0; i &lt; 5; i++) data[i] = i;    // writes the elements 0..4
 *   for (i = 0; i &lt; 10; i++) use(data[i]);  // reads the elements 0..9
 * </pre>
 *
 * <p>★ Not every {@code new} is the same, and the difference is one the
 * front end had in hand and dropped.  C++ has two spellings:
 * {@code new int[10]} DEFAULT-initialises the elements (a scalar element's
 * value is indeterminate), {@code new int[10]()} VALUE-initialises them (a
 * scalar element is zero).  CDT's DOM tells the two apart - the first has
 * no new-initializer, the second has an empty one - and R456 puts that
 * fact into the IR.</p>
 *
 * <p>So the cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r456-new-partial-init} - the block is written on its
 *       first half only: the write does not cover the read.</li>
 *   <li>{@code c457-r456-new-no-init} - the block is never written at all.
 *       The finding has to stay, and it has to MOVE: the ADDRESS of an
 *       element is defined (the pointer the program holds is a real
 *       pointer), so the finding that names the address is a
 *       mis-attribution, and the one that names the content is the right
 *       one.</li>
 * </ul>
 *
 * <p>The guards pin the ways the answer is NOT a finding:</p>
 *
 * <ul>
 *   <li>the allocation VALUE-initialised its elements ({@code new int[10]()}
 *       - a scalar element is zero, so there is nothing to find),</li>
 *   <li>the write's element is not identifiable, the READ's element is not
 *       identifiable, the write covered every element, and the index is a
 *       CONSTANT - the same four ways the interval criterion stays
 *       permissive.</li>
 * </ul>
 *
 * <p>★ One guard pins a COUNT rather than a silence: the element type is a
 * CLASS.  The default constructor decides what the members hold, and that
 * is not knowable here, so the block is not one of the uninitialised-storage
 * blocks - but the shape still has a finding (the field-level one of R454:
 * the first half of the elements was written and the whole length is read).
 * If the object mechanism took the class element over, the shape would
 * report TWICE.</p>
 */
public final class R456MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on
     * @param reportMessage  a fragment the finding's message has to carry
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[][] reportFiles, String reportFunction,
                        String reportMessage,
                        String[][] quietFiles,
                        int reportCount, int quietCount) { }

    private R456MatrixCases() { }

    /** The declarations every case of the round shares. */
    private static final String DECL = "extern void use(int v);\n";

    /**
     * The C++ block, written on its first half only.
     *
     * @param name  the name of the function
     * @return the source of the shape
     */
    private static String partial(String name) {
        return DECL
                + "void " + name + "(void) {\n"
                + "  int *data;\n"
                + "  int i;\n"
                + "  data = new int[10];\n"
                + "  for (i = 0; i < 5; i++) { data[i] = i; }\n"
                + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                + "}\n";
    }

    /**
     * The C++ block, written on every element.
     *
     * @param name  the name of the function
     * @return the source of the shape
     */
    private static String full(String name) {
        return DECL
                + "void " + name + "(void) {\n"
                + "  int *data;\n"
                + "  int i;\n"
                + "  data = new int[10];\n"
                + "  for (i = 0; i < 10; i++) { data[i] = i; }\n"
                + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                + "}\n";
    }

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The shape: a C++ block whose first half is written and whose
        //    whole length is read - the default-initialised `new`.
        out.add(cell("c457-r456-new-partial-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r456newpartial.cpp", partial("r456_new_partial")},
                },
                "r456_new_partial",
                "call passes uninitialized local",
                new String[][] {
                    {"r456newpartialquiet.cpp", full("r456_new_partial")},
                },
                1, 0));

        // ── The block is never written at all.  The finding has to stay,
        //    and it has to MOVE: the ADDRESS of an element is defined (the
        //    pointer the program holds is a real pointer), so the finding
        //    that names the address is a mis-attribution and the one that
        //    names the content is the right one.
        out.add(cell("c457-r456-new-no-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r456newnoinit.cpp",
                        DECL
                        + "void r456_new_no_init(void) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = new int[10];\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                        + "}\n"},
                },
                "r456_new_no_init",
                "call passes uninitialized local",
                new String[][] {
                    {"r456newnoinitquiet.cpp", full("r456_new_no_init")},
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
                    .message(c.reportMessage());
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
     *   <li>the allocation VALUE-initialised its elements - a scalar
     *       element is zero, so there is nothing to find;</li>
     *   <li>the element type is a CLASS - the default constructor decides
     *       what the members hold, and that is not knowable here;</li>
     *   <li>the WRITE's element is not identifiable - it may have covered
     *       every element, so nothing can be said about the elements it
     *       missed;</li>
     *   <li>the READ's element is not identifiable - the comparison
     *       between the read and the writes is not made at all;</li>
     *   <li>the write covered every element - there is no gap;</li>
     *   <li>the index is a CONSTANT - a constant is not a bound the reader
     *       can use, so the comparison stays permissive.</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r456-new-value-init",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r456newvalueinit.cpp",
                        DECL
                        + "void r456_new_value_init(void) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = new int[10]();\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                        + "}\n")
                .build());
        // ★ The element type is a CLASS.  The default constructor decides
        //    what the members hold, and that is not knowable here, so the
        //    block is NOT one of the uninitialised-storage blocks - and
        //    the object mechanism must not take it over.  The finding
        //    that IS there is the field-level one (R454): the first half
        //    of the elements was written, the whole length is read, so
        //    the members of the elements nobody wrote on are read.
        //    ★ The count is what pins the round: if the object mechanism
        //    took the class element over, this shape would report TWICE
        //    (the field finding and the storage finding).
        out.add(MiniCase.builder("c457-r456-new-class-element",
                "CWE-457", UninitializedReadChecker.class)
                .expect(1)
                .file("r456newclasselement.cpp",
                        DECL
                        + "struct Widget { int v; };\n"
                        + "void r456_new_class_element(void) {\n"
                        + "  Widget *data;\n"
                        + "  int i;\n"
                        + "  data = new Widget[10];\n"
                        + "  for (i = 0; i < 5; i++) { data[i].v = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i].v); }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r456-new-unknown-write-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r456newunknownwrite.cpp",
                        DECL
                        + "void r456_new_unknown_write(int k) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = new int[10];\n"
                        + "  data[k] = 1;\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r456-new-unknown-read-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r456newunknownread.cpp",
                        DECL
                        + "void r456_new_unknown_read(int k) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = new int[10];\n"
                        + "  for (i = 0; i < 5; i++) { data[i] = i; }\n"
                        + "  use(data[k]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r456-new-full-write",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r456newfullwrite.cpp", full("r456_new_full_write"))
                .build());
        out.add(MiniCase.builder("c457-r456-new-constant-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r456newconstantindex.cpp",
                        DECL
                        + "void r456_new_constant_index(void) {\n"
                        + "  int *data;\n"
                        + "  data = new int[10];\n"
                        + "  data[0] = 1;\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        return out;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[][] reportFiles, String reportFunction,
                             String reportMessage,
                             String[][] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                reportMessage, quietFiles, reportCount, quietCount);
    }
}
