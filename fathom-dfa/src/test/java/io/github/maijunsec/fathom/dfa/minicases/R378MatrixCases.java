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
 * R378: an indirect call reaches the function its pointer holds.
 *
 * <p>A call through a function pointer names a <em>variable</em>, so the
 * call graph gives it a phantom id and there is no callee to read - the
 * release summary sees no callee at all and the flow stays silent:</p>
 *
 * <pre>
 *   void badSink(char *data) { free(data); }   // the release
 *   void bad() {
 *     char *data;
 *     void (*funcPtr) (char *) = badSink;      // the pointer holds the NAME
 *     data = (char *)malloc(100);
 *     free(data);                              // the first release
 *     funcPtr(data);                           // the second one
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 44 shape ("data passed as an
 * argument to a function called via a function pointer"), and flow 65
 * is the same shape across the translation units.</p>
 *
 * <p>The target is in the IR: the front end keeps the function's name
 * as a string constant in the pointer's slot, and the shared reader
 * {@code CalleeTargets} already knows how to follow the pointer - R294
 * gave it to the leak checker for the same reason.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r378-function-pointer} - the corpus flow 44
 *       shape, and its TWIN: the same code with a pointer to a sink
 *       that frees nothing;</li>
 *   <li>{@code c415-r378-function-pointer-cross-file} - the corpus flow
 *       65 shape, where the sink is in another translation unit;</li>
 *   <li>{@code c415-r378-function-pointer-chain} - the pointer reaches
 *       a helper that hands the argument on, so the release is one hop
 *       further down the chain.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the pointer
 * reaches a sink that frees nothing, or the caller does not release
 * the block.  Either way the block is released once, and there is no
 * double free.</p>
 */
public final class R378MatrixCases {

    private R378MatrixCases() { }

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
     * The caller: it releases the block and then hands it to the
     * function the pointer holds.
     *
     * @param name    the caller's name
     * @param target  the function the pointer holds
     * @param decl    the declaration of the target, when it is external
     * @param releases whether the caller releases the block itself
     */
    private static String caller(String name, String target, String decl,
                                 boolean releases) {
        return decl
                + "void " + name + "()\n"
                + "{\n"
                + "    char *data;\n"
                + "    void (*funcPtr) (char *) = " + target + ";\n"
                + "    data = (char *)malloc(100);\n"
                + (releases ? "    free(data);\n" : "")
                + "    funcPtr(data);\n"
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the pointer reaches a sink that releases ─────────────────
        // The twin: the same code with a pointer to a sink that frees
        // nothing - the block is released once.
        out.add(new Cell("c415-r378-function-pointer",
                new String[][] {
                    { "r378_ptr.c", DECL
                        + "static void r378_sink(char *data)\n"
                        + "{\n"
                        + "    free(data);\n"
                        + "}\n"
                        + caller("r378_caller", "r378_sink", "", true) },
                }, 1, "r378_caller",
                new String[][] {
                    { "r378_ptr_quiet.c", DECL
                        + "static void r378_sink(char *data)\n"
                        + "{\n"
                        + "    ;\n"
                        + "}\n"
                        + caller("r378_caller", "r378_sink", "", true) },
                }, 0));

        // ── the sink is in another translation unit ───────────────────
        // The pointer holds an EXTERNAL name, so the target has to be
        // found in the whole program.
        out.add(new Cell("c415-r378-function-pointer-cross-file",
                new String[][] {
                    { "r378_sink.c", DECL
                        + "void r378_sink(char *data)\n"
                        + "{\n"
                        + "    free(data);\n"
                        + "}\n" },
                    { "r378_crossfile.c", DECL
                        + caller("r378_caller", "r378_sink",
                                "void r378_sink(char *data);\n", true) },
                }, 1, "r378_caller",
                new String[][] {
                    { "r378_sink.c", DECL
                        + "void r378_sink(char *data)\n"
                        + "{\n"
                        + "    free(data);\n"
                        + "}\n" },
                    { "r378_crossfile_quiet.c", DECL
                        + caller("r378_caller", "r378_sink",
                                "void r378_sink(char *data);\n", false) },
                }, 0));

        // ── the pointer reaches a helper that hands the argument on ──
        // The release is one hop further down the chain, so the
        // summary has to cross it as well.
        out.add(new Cell("c415-r378-function-pointer-chain",
                new String[][] {
                    { "r378_chain.c", DECL
                        + "static void r378_sink(char *data)\n"
                        + "{\n"
                        + "    free(data);\n"
                        + "}\n"
                        + "static void r378_middle(char *data)\n"
                        + "{\n"
                        + "    r378_sink(data);\n"
                        + "}\n"
                        + caller("r378_caller", "r378_middle", "", true) },
                }, 1, "r378_caller",
                new String[][] {
                    { "r378_chain_quiet.c", DECL
                        + "static void r378_sink(char *data)\n"
                        + "{\n"
                        + "    free(data);\n"
                        + "}\n"
                        + "static void r378_middle(char *data)\n"
                        + "{\n"
                        + "    r378_sink(data);\n"
                        + "}\n"
                        + caller("r378_caller", "r378_middle", "", false) },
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
