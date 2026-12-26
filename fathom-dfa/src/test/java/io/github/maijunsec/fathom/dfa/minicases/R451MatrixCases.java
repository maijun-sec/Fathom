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
 * R451: the capability matrix, hundred-and-thirty-seventh edition - a HEAP
 * BLOCK is an object with its own storage, and that storage holds nothing
 * until something stores into it.
 *
 * <p>A heap allocation lowers to a call whose RESULT is the object:</p>
 *
 * <pre>
 *   data = (int*)malloc(40);  -&gt;  call_0 = malloc_0(40)
 *                                  cast_0 = (int*) call_0
 *                                  data_1 = cast_0
 *   printIntLine(data[i]);    -&gt;  gep_0 = gep data_1, i_1
 *                                  load_0 = *(gep_0)
 * </pre>
 *
 * <p>R450 asked the same question about a stack array; the answer for a
 * heap block is the same question, so the two share one mechanism.</p>
 *
 * <p>The cell carries the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r451-heap-slot} - a block that was allocated and read
 *       without anything ever writing into it.</li>
 * </ul>
 *
 * <p>The guards pin the ways the block IS defined even though no store is
 * visible next to the read: the CALLEE wrote through it, the block's
 * ADDRESS went into a container, the write went through a MERGE we cannot
 * attribute, and {@code calloc} hands back a block that is already
 * zeroed.</p>
 */
public final class R451MatrixCases {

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

    private R451MatrixCases() { }

    /** The declarations every case of the round shares. */
    private static final String DECL =
            "extern void *malloc(unsigned long size);\n"
            + "extern void *calloc(unsigned long n, unsigned long size);\n"
            + "extern void use(int v);\n"
            + "extern void fill(int *p);\n"
            + "extern int flag(void);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The shape: a heap block that was allocated and read, with
        //    nothing ever writing into it.
        out.add(cell("c457-r451-heap-slot", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r451heap.c",
                        DECL
                        + "void r451_heap(void) {\n"
                        + "  int *data;\n"
                        + "  data = (int*)malloc(40);\n"
                        + "  use(data[0]);\n"
                        + "}\n"},
                },
                "r451_heap",
                new String[][] {
                    {"r451heapquiet.c",
                        DECL
                        + "void r451_heap(void) {\n"
                        + "  int *data;\n"
                        + "  data = (int*)malloc(40);\n"
                        + "  data[0] = 1;\n"
                        + "  use(data[0]);\n"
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
     *   <li>the CALLEE wrote through the block - the write is not a
     *       {@code Store} in this function;</li>
     *   <li>the block's ADDRESS went into a CONTAINER - a struct member
     *       now holds it, and somebody may write through that copy;</li>
     *   <li>the write went through a MERGE - the merged variable may have
     *       carried the block, so the write cannot be attributed;</li>
     *   <li>{@code calloc} hands back a block that is already zeroed.</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r451-heap-write-through-call",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r451heapcall.c",
                        DECL
                        + "void r451_heap_call(void) {\n"
                        + "  int *data;\n"
                        + "  data = (int*)malloc(40);\n"
                        + "  fill(data);\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r451-heap-container",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r451heapcontainer.c",
                        "struct Holder { int *p; };\n"
                        + DECL
                        + "void r451_heap_container(void) {\n"
                        + "  int *data;\n"
                        + "  struct Holder h;\n"
                        + "  data = (int*)malloc(40);\n"
                        + "  h.p = data;\n"
                        + "  h.p[0] = 1;\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r451-heap-merge",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r451heapmerge.c",
                        DECL
                        + "void r451_heap_merge(void) {\n"
                        + "  int *data;\n"
                        + "  int *alias;\n"
                        + "  data = (int*)malloc(40);\n"
                        + "  if (flag()) { alias = data; } else { alias = data; }\n"
                        + "  alias[0] = 1;\n"
                        + "  use(data[0]);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r451-calloc",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r451calloc.c",
                        DECL
                        + "void r451_calloc(void) {\n"
                        + "  int *data;\n"
                        + "  data = (int*)calloc(10, sizeof(int));\n"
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
