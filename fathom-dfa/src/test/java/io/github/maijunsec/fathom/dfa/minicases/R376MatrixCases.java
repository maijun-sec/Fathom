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
 * R376: the returned pointer carries the callee's release.
 *
 * <p>A callee that frees a pointer and returns it hands the caller a
 * pointer that is <em>already released</em>, and the caller's own release
 * of it is the second release of one block.  The call graph never says
 * so, because the release happened inside the callee:</p>
 *
 * <pre>
 *   char *badSource(char *data) {
 *     data = (char *)malloc(100);
 *     free(data);          // the release, inside the callee
 *     return data;         // the caller receives a released pointer
 *   }
 *   void bad() {
 *     char *data = NULL;
 *     data = badSource(data);
 *     free(data);          // the second release
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 42 shape ("data returned from one
 * function to another"), and flow 61 is the same shape across the
 * translation units.</p>
 *
 * <p>Before this round the engine reported nothing: the release summary
 * only knew about the <em>arguments</em> of a call, and a value that
 * comes back <em>out</em> of a call was not a release at all.</p>
 *
 * <p>The fix gives the callee a second question to answer - "do you
 * release the value you return?" - and binds the answer to the caller's
 * own variable that receives the result.  The match is on the SSA
 * identity, so a callee that frees a pointer, allocates a new one and
 * returns <em>that</em> is not a match: the value it returns was not
 * released.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r376-return-value-released} - the corpus flow 42
 *       shape;</li>
 *   <li>{@code c415-r376-return-value-cross-file} - the corpus flow 61
 *       shape, where the source is in another translation unit;</li>
 *   <li>{@code c415-r376-return-value-direct-free} - the result is
 *       freed directly, so no variable receives it.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the callee does
 * not release what it returns, or the caller does not release it
 * either.  Either way the block is released once, and there is no double
 * free.</p>
 */
public final class R376MatrixCases {

    private R376MatrixCases() { }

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
            + "extern void *malloc(unsigned long size);\n";

    /**
     * The source: it allocates, releases and returns the pointer.
     *
     * @param name    the source's name
     * @param staticFn whether the source is static
     * @param releases whether the source releases what it returns
     */
    private static String source(String name, boolean staticFn,
                                 boolean releases) {
        return (staticFn ? "static " : "") + "char *" + name + "(char *data)\n"
                + "{\n"
                + "  data = (char *)malloc(100);\n"
                + (releases ? "  free(data);\n" : "")
                + "  return data;\n"
                + "}\n";
    }

    /**
     * The caller: it receives the result and releases it again.
     *
     * @param name    the caller's name
     * @param decl    the declaration of the source
     * @param releases whether the caller releases the result
     * @param direct  whether the result is freed directly
     */
    private static String caller(String name, String decl, boolean releases,
                                 boolean direct) {
        if (direct) {
            return decl
                    + "void " + name + "()\n"
                    + "{\n"
                    + "  char *data = NULL;\n"
                    + "  free(r376_source(data));\n"
                    + "}\n";
        }
        return decl
                + "void " + name + "()\n"
                + "{\n"
                + "  char *data = NULL;\n"
                + "  data = r376_source(data);\n"
                + (releases ? "  free(data);\n" : "")
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the corpus flow 42 shape ────────────────────────────────
        // The source releases what it returns, and the caller releases
        // it again: the block is released twice.
        out.add(new Cell("c415-r376-return-value-released",
                new String[][] {
                    { "r376_onefile.c", DECL
                        + source("r376_source", true, true)
                        + caller("r376_caller", "", true, false) },
                }, 1, "r376_caller",
                new String[][] {
                    { "r376_onefile_quiet.c", DECL
                        + source("r376_source", true, true)
                        + caller("r376_caller", "", false, false) },
                }, 0));

        // ── the corpus flow 61 shape ────────────────────────────────
        // The source is in another translation unit, so the release has
        // to cross the file boundary to reach the caller.
        out.add(new Cell("c415-r376-return-value-cross-file",
                new String[][] {
                    { "r376_source.c", DECL
                        + source("r376_source", false, true) },
                    { "r376_crossfile.c", DECL
                        + caller("r376_caller",
                                "char *r376_source(char *data);\n", true, false) },
                }, 1, "r376_caller",
                new String[][] {
                    { "r376_source.c", DECL
                        + source("r376_source", false, true) },
                    { "r376_crossfile_quiet.c", DECL
                        + caller("r376_caller",
                                "char *r376_source(char *data);\n", false, false) },
                }, 0));

        // ── the result is freed directly ────────────────────────────
        // No variable receives the result, so the release is carried by
        // the call itself.
        out.add(new Cell("c415-r376-return-value-direct-free",
                new String[][] {
                    { "r376_direct.c", DECL
                        + source("r376_source", true, true)
                        + caller("r376_caller", "", true, true) },
                }, 1, "r376_caller",
                new String[][] {
                    { "r376_direct_quiet.c", DECL
                        + source("r376_source", true, false)
                        + caller("r376_caller", "", true, true) },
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
