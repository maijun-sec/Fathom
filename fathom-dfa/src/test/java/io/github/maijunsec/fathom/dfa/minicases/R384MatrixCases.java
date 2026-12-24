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

import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;

/**
 * R384: the release travels through a container.
 *
 * <p>A caller that frees a block, puts the pointer into a container and
 * calls a helper that reads one element of the container back releases
 * that block twice:</p>
 *
 * <pre>
 *   void badSink(vector&lt;char *&gt; v);
 *   void bad() {
 *       char *data = (char *)malloc(100);
 *       free(data);              // the first release
 *       vector&lt;char *&gt; v;
 *       v.insert(v.end(), 1, data);
 *       v.insert(v.end(), 1, data);
 *       v.insert(v.end(), 1, data);
 *       badSink(v);
 *   }
 *   void badSink(vector&lt;char *&gt; v) {
 *       char *data = v[2];       // the third element - the pointer again
 *       free(data);              // the second release
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 72 shape ("data passed in a vector
 * from one function to another in different source files"), and flow 73
 * is the same shape with a {@code list} whose last element the helper
 * reads with {@code back()}.</p>
 *
 * <p>Both sides of the call already knew something, and the two halves
 * did not meet:</p>
 *
 * <ul>
 *   <li>the <b>callee</b> said "I release the element at index 2 of my
 *       parameter" - the shared reader of the parameters a callee
 *       releases already reads the subscript;</li>
 *   <li>the <b>caller</b> said nothing: the place "element 2 of the
 *       container" had no value, because a container's append was not
 *       one of the writes the place reader knew.</li>
 * </ul>
 *
 * <p>So the container's append is now a write into a place - the element
 * the append fills, named by the ordinal of the append - and the caller
 * and the callee name the same element.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r384-container-element} - the corpus flow 72 shape,
 *       and its TWIN: the caller does not release the block;</li>
 *   <li>{@code c415-r384-container-back} - the corpus flow 73 shape: the
 *       helper reads the container's LAST element;</li>
 *   <li>{@code c415-r384-container-other-element} - the helper reads
 *       another element, which holds another pointer, and its TWIN: the
 *       helper reads the element that holds the released pointer;</li>
 *   <li>{@code c415-r384-container-parameter} - the container arrives as
 *       a parameter, so its elements cannot be counted, and its TWIN:
 *       the container is a local of the caller.</li>
 * </ul>
 */
public final class R384MatrixCases {

    private R384MatrixCases() { }

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction,
                        String[][] quietFiles, int quietCount) { }

    /** The declarations every unit shares. */
    private static final String DECL =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long n);\n";

    /**
     * The caller: it releases the block, puts the pointer into a
     * container and calls the helper.
     *
     * @param name      the caller's name
     * @param param     the container as a parameter of the caller, or the
     *                  empty string when it is a local
     * @param container the container's declaration
     * @param release   what the caller does with the block
     * @param type      the container's type
     * @param append    how the pointer goes into the container
     * @return the source of the caller
     */
    private static String caller(String name, String param,
            String container, String release, String type, String append) {
        return "void " + name + "(" + param + ")\n"
                + "{\n"
                + "    char *data = (char *)malloc(100);\n"
                + release
                + container
                + "    " + append + "\n"
                + "    " + append + "\n"
                + "    " + append + "\n"
                + "    r384_sink(v);\n"
                + "}\n";
    }

    /**
     * The helper: it reads one element of the container and releases it.
     *
     * @param type the container's type
     * @param read the expression that reads the element
     * @return the source of the helper
     */
    private static String sink(String type, String read) {
        return "void r384_sink(" + type + " v)\n"
                + "{\n"
                + "    char *data = " + read + ";\n"
                + "    free(data);\n"
                + "}\n";
    }

    /** The declaration of the helper, before the caller uses it. */
    private static String forward(String type) {
        return "void r384_sink(" + type + " v);\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the corpus flow 72 shape: a vector, read by subscript ────
        // The twin: the caller does NOT release the block.
        out.add(new Cell("c415-r384-container-element",
                new String[][] {
                    { "r384_vector.cpp", DECL
                        + forward("vector<char *>")
                        + caller("r384_bad", "",
                                "    vector<char *> v;\n",
                                "    free(data);\n", "vector<char *>",
                                "v.insert(v.end(), 1, data);")
                        + sink("vector<char *>", "v[2]") },
                }, 1, "r384_bad",
                new String[][] {
                    { "r384_vector_quiet.cpp", DECL
                        + forward("vector<char *>")
                        + caller("r384_bad", "",
                                "    vector<char *> v;\n",
                                "", "vector<char *>",
                                "v.insert(v.end(), 1, data);")
                        + sink("vector<char *>", "v[2]") },
                }, 0));

        // ── the corpus flow 73 shape: a list, read by back() ────────
        // The twin: the caller does NOT release the block.
        out.add(new Cell("c415-r384-container-back",
                new String[][] {
                    { "r384_list.cpp", DECL
                        + forward("list<char *>")
                        + caller("r384_bad", "",
                                "    list<char *> v;\n",
                                "    free(data);\n", "list<char *>",
                                "v.push_back(data);")
                        + sink("list<char *>", "v.back()") },
                }, 1, "r384_bad",
                new String[][] {
                    { "r384_list_quiet.cpp", DECL
                        + forward("list<char *>")
                        + caller("r384_bad", "",
                                "    list<char *> v;\n",
                                "", "list<char *>",
                                "v.push_back(data);")
                        + sink("list<char *>", "v.back()") },
                }, 0));

        // ── the helper reads ANOTHER element ─────────────────────────
        // The container holds three pointers and only the first one was
        // released.  The twin: the helper reads the element that holds
        // the released pointer.
        out.add(new Cell("c415-r384-container-other-element",
                new String[][] {
                    { "r384_elements.cpp", DECL
                        + forward("vector<char *>")
                        + "void r384_bad()\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    char *other = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    vector<char *> v;\n"
                        + "    v.insert(v.end(), 1, data);\n"
                        + "    v.insert(v.end(), 1, other);\n"
                        + "    v.insert(v.end(), 1, other);\n"
                        + "    r384_sink(v);\n"
                        + "}\n"
                        + sink("vector<char *>", "v[0]") },
                }, 1, "r384_bad",
                new String[][] {
                    { "r384_elements_quiet.cpp", DECL
                        + forward("vector<char *>")
                        + "void r384_bad()\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    char *other = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    vector<char *> v;\n"
                        + "    v.insert(v.end(), 1, data);\n"
                        + "    v.insert(v.end(), 1, other);\n"
                        + "    v.insert(v.end(), 1, other);\n"
                        + "    r384_sink(v);\n"
                        + "}\n"
                        + sink("vector<char *>", "v[1]") },
                }, 0));

        // ── the container arrives as a parameter ─────────────────────
        // A container that came from somewhere already holds elements
        // the analysis cannot count, so the element an append fills has
        // no known index.  The twin: the container is a local of the
        // caller.
        out.add(new Cell("c415-r384-container-parameter",
                new String[][] {
                    { "r384_parameter.cpp", DECL
                        + forward("vector<char *>")
                        + caller("r384_bad", "",
                                "    vector<char *> v;\n",
                                "    free(data);\n", "vector<char *>",
                                "v.insert(v.end(), 1, data);")
                        + sink("vector<char *>", "v[2]") },
                }, 1, "r384_bad",
                new String[][] {
                    { "r384_parameter_quiet.cpp", DECL
                        + forward("vector<char *>")
                        + caller("r384_bad", "vector<char *> v",
                                "", "", "vector<char *>",
                                "v.insert(v.end(), 1, data);")
                        + sink("vector<char *>", "v[2]") },
                }, 0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(c.reportCount())
                    .message("FreeSink reached Freed")
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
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
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(0);
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(0);
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
