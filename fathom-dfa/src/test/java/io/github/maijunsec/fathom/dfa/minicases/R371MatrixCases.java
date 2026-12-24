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
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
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

import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R371: a placement new builds the object inside a buffer the caller
 * supplies - it allocates nothing - and the front end used to drop the
 * placement argument.
 *
 * <pre>
 *   char buffer[1];
 *   char *p = new(buffer) char;   // the object lives in the buffer
 *   *p = 'A';
 *   delete p;                      // gives back a stack address
 * </pre>
 *
 * <p>The allocation used to look exactly like a plain {@code new char},
 * so an analysis could not tell "the object is on the heap" from "the
 * object sits in a stack buffer" - and the release of the latter stayed
 * silent.  The Juliet CWE-590 {@code delete_<type>_placement_new_*}
 * families are exactly that shape, and every one of their buckets was
 * silent.</p>
 *
 * <p><b>The object inherits the kind of its buffer.</b>  The memory the
 * object lives in is the buffer's memory, so an object in a stack array
 * is a STACK object, an object in a static array is a STATIC one, and an
 * object in a block from the C allocator is a MALLOC one.  The rule then
 * judges the release the way it judges every other release: against the
 * kind of the memory it gives back.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c590-r371-placement-stack-buffer} - the object is built in
 *       a stack array and released with {@code delete};</li>
 *   <li>{@code c590-r371-placement-static-buffer} - the object is built in
 *       a block-scope {@code static} array;</li>
 *   <li>{@code c590-r371-placement-heap-buffer} - the object is built in a
 *       block from the C allocator, so the release has to match THAT
 *       allocator: {@code delete} is a mismatch and {@code free} is
 *       not.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the deciding fact changed - the object is built by the allocator
 * instead of in a caller-supplied buffer, or the release matches the
 * allocator the buffer came from.</p>
 */
public final class R371MatrixCases {

    private R371MatrixCases() { }

    /** The declarations the heap-buffer cell uses. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportSource   the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportMessage  the fragment the finding's message carries
     * @param reportFunction the function a finding has to sit on
     * @param quietSource    the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String reportSource, int reportCount,
                        String reportMessage, String reportFunction,
                        String quietSource, int quietCount) { }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the object is built in a STACK array ──────────────────────
        // The buffer lives in the function's frame, so `delete p` gives
        // back a stack address.  The twin lets the allocator build the
        // object, so the release gives back a heap address.
        out.add(new Cell("c590-r371-placement-stack-buffer",
                "void r371_placement_stack() {\n"
                + "  char buffer[1];\n"
                + "  char *p = new(buffer) char;\n"
                + "  *p = 'A';\n"
                + "  delete p;\n"
                + "}\n",
                1, "STACK memory", "r371_placement_stack",
                "void r371_placement_stack() {\n"
                + "  char *p = new char;\n"
                + "  *p = 'A';\n"
                + "  delete p;\n"
                + "}\n",
                0));

        // ── the object is built in a STATIC array ─────────────────────
        // A block-scope `static` has static storage duration: it lives
        // for the whole run of the program, and it is still not the heap.
        out.add(new Cell("c590-r371-placement-static-buffer",
                "void r371_placement_static() {\n"
                + "  static char buffer[1];\n"
                + "  char *p = new(buffer) char;\n"
                + "  *p = 'A';\n"
                + "  delete p;\n"
                + "}\n",
                1, "STATIC memory", "r371_placement_static",
                "void r371_placement_static() {\n"
                + "  char *p = new char;\n"
                + "  *p = 'A';\n"
                + "  delete p;\n"
                + "}\n",
                0));

        // ── the object is built in a HEAP block ───────────────────────
        // The buffer came from the C allocator, so the release has to
        // match THAT allocator: `delete` on it is a mismatch, `free` is
        // the pair.  Both halves of this cell turn on the placement: a
        // plain `new` would make `free` a mismatch and `delete` correct.
        out.add(new Cell("c590-r371-placement-heap-buffer",
                DECL
                + "void r371_placement_heap() {\n"
                + "  char *buffer = (char *)malloc(1);\n"
                + "  char *p = new(buffer) char;\n"
                + "  *p = 'A';\n"
                + "  delete p;\n"
                + "}\n",
                1, "non-heap", "r371_placement_heap",
                DECL
                + "void r371_placement_heap() {\n"
                + "  char *buffer = (char *)malloc(1);\n"
                + "  char *p = new(buffer) char;\n"
                + "  *p = 'A';\n"
                + "  free(p);\n"
                + "}\n",
                0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            out.add(MiniCase.builder(c.id() + "-report", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(c.reportCount())
                    .message(c.reportMessage())
                    .function(c.reportFunction())
                    .file(c.id() + ".cpp", c.reportSource())
                    .build());
            out.add(MiniCase.builder(c.id() + "-quiet", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(c.quietCount())
                    .file(c.id() + "-quiet.cpp", c.quietSource())
                    .build());
        }
        return out;
    }

    /**
     * Every cell, with the count it would have to have set to zero.
     *
     * <p>The measurement probe runs these and prints what the engine
     * actually produces, so the numbers in {@link #all()} are measured
     * rather than guessed.</p>
     */
    public static List<MiniCase> probeCases() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            out.add(MiniCase.builder(c.id() + "-report", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(0)
                    .file(c.id() + ".cpp", c.reportSource())
                    .build());
            out.add(MiniCase.builder(c.id() + "-quiet", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(0)
                    .file(c.id() + "-quiet.cpp", c.quietSource())
                    .build());
        }
        return out;
    }
}
