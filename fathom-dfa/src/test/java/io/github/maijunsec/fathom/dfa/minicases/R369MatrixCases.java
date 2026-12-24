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
 * R369: the address of a local variable designates that variable's own
 * storage, and the front end is the only place that knows where a
 * local lives.
 *
 * <pre>
 *   char local;
 *   local = 'A';
 *   char *p;
 *   p = &amp;local;
 *   delete p;            // frees a stack slot
 * </pre>
 *
 * <p>The IR used to lower an aggregate declaration to an {@code Alloca}
 * and a scalar declaration to nothing at all, so the storage duration of
 * a scalar local was not in the IR.  An analysis that asks "where does
 * {@code &amp;x} point" had no way to tell a stack object from a heap
 * one, and a release of it stayed silent - the Juliet
 * {@code delete_char_declare_*} and {@code delete_char_static_*}
 * families of CWE-590 are exactly that shape, and they were silent in
 * every one of their buckets.</p>
 *
 * <p>The property is a fact about the DECLARATION, so the declaration is
 * where it is recorded: the front end publishes the storage duration of
 * every block-scope variable of a function, and the allocation-kind
 * analysis asks for it when it reads an address.</p>
 *
 * <p><b>The two questions stay apart.</b>  "What does this pointer
 * variable hold" and "where does this variable live" are two different
 * questions: a pointer variable holds a heap block and lives in a stack
 * slot.  The fact therefore lands under the POINTER's name and never
 * under the variable's own name - a copy of the variable's value is not
 * the variable.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c590-r369-scalar-local-address} - the address of a scalar
 *       local (the Juliet {@code declare} shape);</li>
 *   <li>{@code c590-r369-static-local-address} - the address of a
 *       block-scope {@code static} (the Juliet {@code static} shape);</li>
 *   <li>{@code c590-r369-struct-local-address} - the address of a class
 *       object;</li>
 *   <li>{@code c590-r369-pointer-local-address} - the address of a
 *       POINTER variable, whose slot is on the stack even though the
 *       block it holds is on the heap.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the object the released pointer designates moved from the stack
 * to the heap.  Nothing else changes, so the quiet half fails for the
 * same reason the reporting half succeeds.</p>
 */
public final class R369MatrixCases {

    private R369MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /** The struct the class-object cell uses. */
    private static final String PAIR =
            "struct R369Pair { int a; int b; };\n";

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportSource   the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param quietSource    the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String reportSource, int reportCount,
                        String reportFunction, String quietSource,
                        int quietCount) { }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the address of a SCALAR local ─────────────────────────────
        // The buffer lives in the function's frame, so `delete p` gives
        // back a stack address.  The twin moves the buffer to the heap.
        out.add(new Cell("c590-r369-scalar-local-address",
                "void r369_scalar() {\n"
                + "  char local;\n"
                + "  local = 'A';\n"
                + "  char *p;\n"
                + "  p = &local;\n"
                + "  delete p;\n"
                + "}\n",
                1, "r369_scalar",
                "void r369_scalar() {\n"
                + "  char *local = new char;\n"
                + "  char *p;\n"
                + "  p = local;\n"
                + "  delete p;\n"
                + "}\n",
                0));

        // ── the address of a block-scope STATIC ───────────────────────
        // A block-scope `static` has static storage duration: it lives
        // for the whole run of the program, and it is still not the
        // heap.  The front end has to say so - the `static` keyword is
        // otherwise gone from the IR.
        out.add(new Cell("c590-r369-static-local-address",
                "void r369_static() {\n"
                + "  static char local;\n"
                + "  local = 'A';\n"
                + "  char *p;\n"
                + "  p = &local;\n"
                + "  delete p;\n"
                + "}\n",
                1, "r369_static",
                "void r369_static() {\n"
                + "  char *local = new char;\n"
                + "  char *p;\n"
                + "  p = local;\n"
                + "  delete p;\n"
                + "}\n",
                0));

        // ── the address of a class object ─────────────────────────────
        // The same shape with an aggregate: the IR lowers it to an
        // Alloca, so the object's storage was already known - but the
        // fact never reached the POINTER, and the release of the
        // pointer was judged against nothing.
        out.add(new Cell("c590-r369-struct-local-address",
                PAIR
                + "void r369_struct() {\n"
                + "  R369Pair local;\n"
                + "  local.a = 1;\n"
                + "  R369Pair *p;\n"
                + "  p = &local;\n"
                + "  delete p;\n"
                + "}\n",
                1, "r369_struct",
                PAIR
                + "void r369_struct() {\n"
                + "  R369Pair *local = new R369Pair;\n"
                + "  local->a = 1;\n"
                + "  R369Pair *p;\n"
                + "  p = local;\n"
                + "  delete p;\n"
                + "}\n",
                0));

        // ── the address of a POINTER local ────────────────────────────
        // The pointer variable holds a HEAP block and lives in a STACK
        // slot.  Releasing the pointer gives back the slot, so the
        // defect is the stack one - and the block it holds is a
        // different question, which the twin answers correctly.
        out.add(new Cell("c590-r369-pointer-local-address",
                DECL
                + "void r369_pointer() {\n"
                + "  char *local = (char *)malloc(1);\n"
                + "  char **p;\n"
                + "  p = &local;\n"
                + "  free(p);\n"
                + "}\n",
                1, "r369_pointer",
                DECL
                + "void r369_pointer() {\n"
                + "  char **local = (char **)malloc(sizeof(char *));\n"
                + "  char **p;\n"
                + "  p = local;\n"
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
                    .message("memory")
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
