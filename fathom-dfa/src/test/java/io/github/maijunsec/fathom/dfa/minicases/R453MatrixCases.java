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
 * R453: the capability matrix, hundred-and-thirty-ninth edition - a write
 * covers a RANGE of an object's elements, not the whole object.
 *
 * <p>R450 said "the slot is not the contents"; R451 said "a heap block is
 * an object with its own storage".  Both of those answer the question
 * "was this OBJECT written into" - and the answer is a yes or a no.  But
 * a write into element 3 does not define element 7:</p>
 *
 * <pre>
 *   for (i = 0; i &lt; 5; i++) a[i] = i;    // covers the elements 0..4
 *   for (i = 0; i &lt; 10; i++) use(a[i]);   // reads the elements 0..9
 * </pre>
 *
 * <p>The write covers the indices the path condition bounds it to, and the
 * read reaches above every write - so the elements 5..9 were never
 * written, and reading them reads an uninitialised value.</p>
 *
 * <p>The cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r453-partial-init} - a stack array whose first half is
 *       written and whose whole length is read.</li>
 *   <li>{@code c457-r453-heap-partial-init} - the same shape on a heap
 *       block.</li>
 * </ul>
 *
 * <p>The guards pin the ways the answer is NOT a finding: the write's index
 * is unknown (it may have covered anything), the READ's index is unknown
 * (the comparison is not made), the callee wrote through the object's
 * address, and the write covered every element.</p>
 */
public final class R453MatrixCases {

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

    private R453MatrixCases() { }

    /** The declarations every case of the round shares. */
    private static final String DECL =
            "extern void *malloc(unsigned long size);\n"
            + "extern void use(int v);\n"
            + "extern void fill(int *p);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The shape: a stack array whose first half is written and whose
        //    whole length is read.
        out.add(cell("c457-r453-partial-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r453partial.c",
                        DECL
                        + "void r453_partial(void) {\n"
                        + "  int a[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 5; i++) { a[i] = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(a[i]); }\n"
                        + "}\n"},
                },
                "r453_partial",
                new String[][] {
                    {"r453partialquiet.c",
                        DECL
                        + "void r453_partial(void) {\n"
                        + "  int a[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 10; i++) { a[i] = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(a[i]); }\n"
                        + "}\n"},
                },
                1, 0));

        // ── The same shape on a HEAP block.
        out.add(cell("c457-r453-heap-partial-init", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r453heappartial.c",
                        DECL
                        + "void r453_heap_partial(void) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = (int *)malloc(40);\n"
                        + "  for (i = 0; i < 5; i++) { data[i] = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
                        + "}\n"},
                },
                "r453_heap_partial",
                new String[][] {
                    {"r453heappartialquiet.c",
                        DECL
                        + "void r453_heap_partial(void) {\n"
                        + "  int *data;\n"
                        + "  int i;\n"
                        + "  data = (int *)malloc(40);\n"
                        + "  for (i = 0; i < 10; i++) { data[i] = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(data[i]); }\n"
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
     *   <li>the WRITE's index is unknown - it may have covered every
     *       element, so nothing can be said about the elements it
     *       missed;</li>
     *   <li>the READ's index is unknown - the comparison between the
     *       read and the writes is not made at all;</li>
     *   <li>the CALLEE wrote through the object's address - the write is
     *       not a store in this function, so the object's contents are
     *       not knowable here;</li>
     *   <li>the write covered every element - there is no gap.</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r453-unknown-write-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r453unknownwrite.c",
                        DECL
                        + "void r453_unknown_write(int k) {\n"
                        + "  int a[10];\n"
                        + "  int i;\n"
                        + "  a[k] = 1;\n"
                        + "  for (i = 0; i < 10; i++) { use(a[i]); }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r453-unknown-read-index",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r453unknownread.c",
                        DECL
                        + "void r453_unknown_read(int k) {\n"
                        + "  int a[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 5; i++) { a[i] = i; }\n"
                        + "  use(a[k]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r453-write-through-call",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r453writecall.c",
                        DECL
                        + "void r453_write_call(void) {\n"
                        + "  int a[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 5; i++) { a[i] = i; }\n"
                        + "  fill(a);\n"
                        + "  for (i = 0; i < 10; i++) { use(a[i]); }\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r453-full-write",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r453fullwrite.c",
                        DECL
                        + "void r453_full_write(void) {\n"
                        + "  int a[10];\n"
                        + "  int i;\n"
                        + "  for (i = 0; i < 10; i++) { a[i] = i; }\n"
                        + "  for (i = 0; i < 10; i++) { use(a[i]); }\n"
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
