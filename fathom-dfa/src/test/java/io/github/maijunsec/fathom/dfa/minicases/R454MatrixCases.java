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
 * R454: the capability matrix, hundred-and-fortieth edition - a field is
 * written on an ELEMENT, not on an object.
 *
 * <p>R453 made the OBJECT-level criterion an interval: a write into
 * element 3 does not define element 7.  The FIELD-level criterion was
 * still a boolean - "was this field written on this root" - so the
 * Juliet "partial initialisation" families for structs and classes were
 * silent:</p>
 *
 * <pre>
 *   for (i = 0; i &lt; 5; i++) data[i].intOne = i;    // writes the elements 0..4
 *   for (i = 0; i &lt; 10; i++) use(data[i].intOne);   // reads the elements 0..9
 * </pre>
 *
 * <p>The write named the field, so the read of the same field was taken
 * to be initialised - on every element.</p>
 *
 * <p>The facts are on both sides already: the aggregate of the write
 * ({@code insertvalue}) and of the read ({@code extractvalue}) is the
 * LOADED element, and the address of that load is the GEP that names the
 * element.  So the element range of the write and the element range of
 * the read come from the same reader, and the comparison is the same one
 * R453 makes for a whole object.</p>
 *
 * <p>The cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r454-struct-partial-init} - a stack array of structs
 *       whose first half is written and whose whole length is read.</li>
 *   <li>{@code c457-r454-struct-heap-partial-init} - the same shape on a
 *       heap block.</li>
 * </ul>
 *
 * <p>The guards pin the ways the answer is NOT a finding: the write's
 * element is not identifiable (it may have covered everything), the
 * READ's element is not identifiable (the comparison is not made), the
 * write covered every element, and the aggregate is a plain struct slot
 * (no element at all - the R449 path has to stay as it was).</p>
 */
public final class R454MatrixCases {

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

    private R454MatrixCases() { }

    /** The declarations every case of the round shares. */
    private static final String DECL =
            "struct r454TwoInts { int intOne; int intTwo; };\n"
            + "extern void use(int v);\n"
            + "extern void *malloc(unsigned long size);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The shape: a stack array of structs whose first half is
        //    written and whose whole length is read.
        out.add(cell("c457-r454-struct-partial-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r454structpartial.c",
                        DECL
                        + "void r454_struct_partial(void) {\n"
                        + "  struct r454TwoInts data[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 5; i++) { data[i].intOne = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i].intOne); }\n"
                        + "}\n"},
                },
                "r454_struct_partial",
                new String[][] {
                    {"r454structpartialquiet.c",
                        DECL
                        + "void r454_struct_partial(void) {\n"
                        + "  struct r454TwoInts data[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 10; i++) { data[i].intOne = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i].intOne); }\n"
                        + "}\n"},
                },
                1, 0));

        // ── The same shape on a HEAP block.
        out.add(cell("c457-r454-struct-heap-partial-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r454heappartial.c",
                        DECL
                        + "void r454_heap_partial(void) {\n"
                        + "  struct r454TwoInts *data;\n"
                        + "  int i;\n"
                        + "  data = (struct r454TwoInts *)malloc(80);\n"
                        + "  for (i = 0; i < 5; i++) { data[i].intOne = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i].intOne); }\n"
                        + "}\n"},
                },
                "r454_heap_partial",
                new String[][] {
                    {"r454heappartialquiet.c",
                        DECL
                        + "void r454_heap_partial(void) {\n"
                        + "  struct r454TwoInts *data;\n"
                        + "  int i;\n"
                        + "  data = (struct r454TwoInts *)malloc(80);\n"
                        + "  for (i = 0; i < 10; i++) { data[i].intOne = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i].intOne); }\n"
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
     * The guards of the round: shapes whose answer is NOT a finding.
     *
     * <ul>
     *   <li>the WRITE's element is not identifiable - it may have covered
     *       every element, so nothing can be said about the elements it
     *       missed;</li>
     *   <li>the READ's element is not identifiable - the comparison
     *       between the read and the writes is not made at all;</li>
     *   <li>the write covered every element - there is no gap;</li>
     *   <li>the aggregate is a plain struct SLOT - there is no element
     *       at all, and the R449 path has to stay as it was.</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r454-unknown-write-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r454unknownwrite.c",
                        DECL
                        + "void r454_unknown_write(int k) {\n"
                        + "  struct r454TwoInts data[10];\n"
                        + "  int i;\n"
                        + "  data[k].intOne = 1;\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i].intOne); }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r454-unknown-read-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r454unknownread.c",
                        DECL
                        + "void r454_unknown_read(int k) {\n"
                        + "  struct r454TwoInts data[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 5; i++) { data[i].intOne = i; }\n"
                        + "  use(data[k].intOne);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r454-full-write",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r454fullwrite.c",
                        DECL
                        + "void r454_full_write(void) {\n"
                        + "  struct r454TwoInts data[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 10; i++) { data[i].intOne = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i].intOne); }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r454-field-slot",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r454fieldslot.c",
                        DECL
                        + "void r454_field_slot(void) {\n"
                        + "  struct r454TwoInts s;\n"
                        + "  s.intOne = 1;\n"
                        + "  use(s.intOne);\n"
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
