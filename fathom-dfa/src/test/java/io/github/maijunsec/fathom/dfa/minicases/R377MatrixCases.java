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
 * R377: the object a reference parameter receives is the caller's own.
 *
 * <p>A C++ reference parameter <em>is</em> the caller's variable: what
 * the callee writes into it lands in the caller's variable.  When the
 * callee writes a value it has already released into such a parameter,
 * the caller's variable holds a released pointer - and the caller's own
 * release of that variable is the second release of one block:</p>
 *
 * <pre>
 *   void badSource(char * &amp;data) {
 *     data = new char;
 *     delete data;          // the release, inside the callee
 *   }
 *   void bad() {
 *     char *data = NULL;
 *     badSource(data);      // the caller's variable now holds a released pointer
 *     delete data;          // the second release
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 43 shape ("data flows using a C++
 * reference from one function to another"), and flow 62 is the same
 * shape across the translation units.</p>
 *
 * <p>The front end lowers the reference binding to a copy, so the
 * caller's variable is <em>not</em> updated in the IR - the write is
 * gone.  What survives is the parameter's TYPE ({@code char*&}), and
 * the type is what decides: a by-value pointer parameter that the
 * callee reassigns holds the callee's OWN value, and the caller's
 * variable is untouched.  The two cases are the difference between a
 * real finding and a manufactured one.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r377-reference-parameter} - the corpus flow 43
 *       shape, and its by-value TWIN: the same code with a by-value
 *       parameter releases the callee's own copy, and there is no
 *       double free;</li>
 *   <li>{@code c415-r377-reference-cross-file} - the corpus flow 62
 *       shape, where the source is in another translation unit;</li>
 *   <li>{@code c415-r377-reference-second-parameter} - the reference
 *       parameter is the second one, so the binding has to use the
 *       position.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the parameter is
 * a by-value one, or the caller does not release the variable.  Either
 * way the block is released once, and there is no double free.</p>
 */
public final class R377MatrixCases {

    private R377MatrixCases() { }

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

    /**
     * The source: it writes a value into its parameter and releases it.
     *
     * @param name     the source's name
     * @param param    the parameter's declaration
     * @param releases whether the source releases what it wrote
     */
    private static String source(String name, String param, boolean releases) {
        return "namespace r377\n"
                + "{\n"
                + "void " + name + "(" + param + "data)\n"
                + "{\n"
                + "    data = new char;\n"
                + (releases ? "    delete data;\n" : "")
                + "}\n"
                + "}\n";
    }

    /**
     * The caller: it receives the value through the reference and
     * releases it again.
     *
     * @param name    the caller's name
     * @param decl    the declaration of the source
     * @param releases whether the caller releases the variable
     */
    private static String caller(String name, String decl, boolean releases) {
        return "namespace r377\n"
                + "{\n"
                + decl
                + "void " + name + "()\n"
                + "{\n"
                + "    char *data;\n"
                + "    data = NULL;\n"
                + "    r377_source(data);\n"
                + (releases ? "    delete data;\n" : "")
                + "}\n"
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the reference parameter, and its by-value twin ───────────
        // The reference parameter is the caller's own variable, so the
        // callee's release leaves the caller holding a released pointer.
        // A by-value parameter holds the callee's own copy instead.
        out.add(new Cell("c415-r377-reference-parameter",
                new String[][] {
                    { "r377_ref.cpp", source("r377_source", "char * &", true)
                        + caller("r377_caller",
                                "void r377_source(char * &data);\n", true) },
                }, 1, "r377_caller",
                new String[][] {
                    { "r377_byvalue.cpp", source("r377_source", "char *", true)
                        + caller("r377_caller",
                                "void r377_source(char *data);\n", true) },
                }, 0));

        // ── the chain crosses the translation units ──────────────────
        // The source is in another file, so the write has to cross the
        // file boundary to reach the caller's variable.
        out.add(new Cell("c415-r377-reference-cross-file",
                new String[][] {
                    { "r377_source.cpp", source("r377_source", "char * &", true) },
                    { "r377_crossfile.cpp", caller("r377_caller",
                            "void r377_source(char * &data);\n", true) },
                }, 1, "r377_caller",
                new String[][] {
                    { "r377_source.cpp", source("r377_source", "char * &", true) },
                    { "r377_crossfile_quiet.cpp", caller("r377_caller",
                            "void r377_source(char * &data);\n", false) },
                }, 0));

        // ── the reference parameter is the SECOND one ───────────────
        // The binding has to use the position: the first argument is a
        // different block.
        out.add(new Cell("c415-r377-reference-second-parameter",
                new String[][] {
                    { "r377_second.cpp",
                        "namespace r377\n"
                        + "{\n"
                        + "void r377_source(char *other, char * &data)\n"
                        + "{\n"
                        + "    data = new char;\n"
                        + "    delete data;\n"
                        + "}\n"
                        + "void r377_caller()\n"
                        + "{\n"
                        + "    char *data;\n"
                        + "    char *other;\n"
                        + "    data = NULL;\n"
                        + "    other = NULL;\n"
                        + "    r377_source(other, data);\n"
                        + "    delete data;\n"
                        + "}\n"
                        + "}\n" },
                }, 1, "r377_caller",
                new String[][] {
                    { "r377_second_quiet.cpp",
                        "namespace r377\n"
                        + "{\n"
                        + "void r377_source(char *other, char * &data)\n"
                        + "{\n"
                        + "    data = new char;\n"
                        + "    delete data;\n"
                        + "}\n"
                        + "void r377_caller()\n"
                        + "{\n"
                        + "    char *data;\n"
                        + "    char *other;\n"
                        + "    data = NULL;\n"
                        + "    other = NULL;\n"
                        + "    r377_source(other, data);\n"
                        + "}\n"
                        + "}\n" },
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
