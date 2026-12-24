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
 * R373: a call argument that carries an address is read in two ways.
 *
 * <p>An argument that holds the ADDRESS of one of the caller's variables
 * can be read by the callee in two ways, and the two are different
 * things:</p>
 *
 * <ul>
 *   <li>the designated variable holds a <b>pointer</b>: the callee reads
 *       a pointer through the argument, so the argument is a pointer to
 *       the caller's pointer variable;</li>
 *   <li>the designated variable holds anything else: the argument
 *       carries a pointer VALUE, and the caller's kind of it belongs to
 *       the callee's parameter.</li>
 * </ul>
 *
 * <p>The reader used to ask "which object does this pointer designate?"
 * and always answered the first way - so a pointer to a plain object was
 * read as a pointer to a pointer, the caller's kind never crossed the
 * call edge, and the release of a stack address in the CALLEE stayed
 * silent.  That is the Juliet CWE-590 flow 41 shape:</p>
 *
 * <pre>
 *   void badSink(char *data) { delete data; }   // the release
 *   void bad() {
 *     char local = 'A';
 *     char *data = &local;                      // the kind
 *     badSink(data);
 *   }
 * </pre>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c590-r373-cross-function-scalar-local} - the caller hands
 *       over the address of a scalar local;</li>
 *   <li>{@code c590-r373-cross-function-static-local} - the address of a
 *       block-scope {@code static};</li>
 *   <li>{@code c590-r373-cross-function-two-hops} - the pointer travels
 *       through a middle function before it is released.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the deciding fact changed - the caller allocates on the heap
 * instead, so the kind that crosses the call edge is the right one and
 * the release is correct.</p>
 */
public final class R373MatrixCases {

    private R373MatrixCases() { }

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

        // ── the caller hands over the address of a SCALAR local ───────
        // The release sits in the CALLEE, so the kind has to cross the
        // call edge.  The twin allocates on the heap, so the kind that
        // crosses is the right one.
        out.add(new Cell("c590-r373-cross-function-scalar-local",
                "void r373_sink(char *data) {\n"
                + "  *data = 'A';\n"
                + "  delete data;\n"
                + "}\n"
                + "void r373_caller() {\n"
                + "  char *data = NULL;\n"
                + "  char local = 'A';\n"
                + "  data = &local;\n"
                + "  r373_sink(data);\n"
                + "}\n",
                1, "STACK memory", "r373_sink",
                "void r373_sink(char *data) {\n"
                + "  *data = 'A';\n"
                + "  delete data;\n"
                + "}\n"
                + "void r373_caller() {\n"
                + "  char *data = NULL;\n"
                + "  data = new char;\n"
                + "  r373_sink(data);\n"
                + "}\n",
                0));

        // ── the caller hands over the address of a STATIC local ────────
        // A block-scope `static` has static storage duration: it lives
        // for the whole run of the program, and it is still not the heap.
        out.add(new Cell("c590-r373-cross-function-static-local",
                "void r373_static_sink(char *data) {\n"
                + "  *data = 'A';\n"
                + "  delete data;\n"
                + "}\n"
                + "void r373_static_caller() {\n"
                + "  char *data = NULL;\n"
                + "  static char local = 'A';\n"
                + "  data = &local;\n"
                + "  r373_static_sink(data);\n"
                + "}\n",
                1, "STATIC memory", "r373_static_sink",
                "void r373_static_sink(char *data) {\n"
                + "  *data = 'A';\n"
                + "  delete data;\n"
                + "}\n"
                + "void r373_static_caller() {\n"
                + "  char *data = NULL;\n"
                + "  data = new char;\n"
                + "  r373_static_sink(data);\n"
                + "}\n",
                0));

        // ── the pointer travels through a middle function ─────────────
        // The kind has to cross TWO call edges, not one.
        out.add(new Cell("c590-r373-cross-function-two-hops",
                "void r373_chain_sink(char *data) {\n"
                + "  *data = 'A';\n"
                + "  delete data;\n"
                + "}\n"
                + "void r373_chain_mid(char *data) {\n"
                + "  r373_chain_sink(data);\n"
                + "}\n"
                + "void r373_chain_caller() {\n"
                + "  char *data = NULL;\n"
                + "  char local = 'A';\n"
                + "  data = &local;\n"
                + "  r373_chain_mid(data);\n"
                + "}\n",
                1, "STACK memory", "r373_chain_sink",
                "void r373_chain_sink(char *data) {\n"
                + "  *data = 'A';\n"
                + "  delete data;\n"
                + "}\n"
                + "void r373_chain_mid(char *data) {\n"
                + "  r373_chain_sink(data);\n"
                + "}\n"
                + "void r373_chain_caller() {\n"
                + "  char *data = NULL;\n"
                + "  data = new char;\n"
                + "  r373_chain_mid(data);\n"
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
