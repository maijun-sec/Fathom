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
 * R375: the release summary has to cross the WHOLE chain.
 *
 * <p>A callee that releases one of its parameters releases the CALLER's
 * argument.  That is a one hop statement, and it was enough for the
 * single hop shapes.  But a callee that only PASSES its parameter on to a
 * function that releases it releases the caller's argument just the
 * same - and the one hop summary cannot see it, because the callee's own
 * body holds no release at all:</p>
 *
 * <pre>
 *   void badSink(char *data) { free(data); }      // the release
 *   void badMiddle(char *data) { badSink(data); }  // no release of its own
 *   void bad() {
 *     char *data = (char *)malloc(100);
 *     free(data);                                  // the first release
 *     badMiddle(data);                             // the second one
 *   }
 * </pre>
 *
 * <p>Before this round the engine read "this call releases the argument"
 * off the callee's OWN body only, so a chain of two, three and four call
 * edges was silent - and the Juliet CWE-415 flow 52 family is made of
 * exactly that shape.</p>
 *
 * <p>The fix computes the summary through the WHOLE chain: the releases
 * a function's call sites carry are computed recursively, and a release
 * that is further down the chain is mapped back onto the parameter it
 * travels through - by the parameter's INDEX, because the position does
 * not change on the way, and the PATH inside the parameter, because the
 * path is what the two sides of a call have to name the same way.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r375-chain-two-hops} - the release crosses one
 *       intermediate function;</li>
 *   <li>{@code c415-r375-chain-cross-file} - the chain crosses the
 *       translation units, so the release has to travel across two call
 *       edges that belong to different units;</li>
 *   <li>{@code c415-r375-chain-second-parameter} - the released parameter
 *       is not the first one, so the mapping has to use the position and
 *       not the name.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the caller does
 * not release the block itself, so the block is released once and there
 * is no double free.</p>
 */
public final class R375MatrixCases {

    private R375MatrixCases() { }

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
     * The caller: it releases the block, and then hands it to the middle
     * function of the chain.
     *
     * @param name    the caller's name
     * @param releases whether the caller releases the block itself
     * @param decl    the declaration of the middle function
     */
    private static String caller(String name, boolean releases, String decl) {
        return decl
                + "void " + name + "() {\n"
                + "  char *data = (char *)malloc(100);\n"
                + (releases ? "  free(data);\n" : "")
                + "  r375_mid(data);\n"
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the release crosses ONE intermediate function ───────────
        // The middle function holds no release of its own, so the one hop
        // summary is empty and the chain is broken there.
        out.add(new Cell("c415-r375-chain-two-hops",
                new String[][] {
                    { "r375_twohop.c", DECL
                        + "static void r375_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n"
                        + "static void r375_mid(char *data) {\n"
                        + "  r375_sink(data);\n"
                        + "}\n"
                        + caller("r375_caller", true, "") },
                }, 1, "r375_caller",
                new String[][] {
                    { "r375_twohop_quiet.c", DECL
                        + "static void r375_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n"
                        + "static void r375_mid(char *data) {\n"
                        + "  r375_sink(data);\n"
                        + "}\n"
                        + caller("r375_caller", false, "") },
                }, 0));

        // ── the chain crosses the translation units ──────────────────
        // The release sits in the first unit, the middle function in the
        // second, and the caller in the third - so the chain has to be
        // read across two call edges that belong to different units.
        out.add(new Cell("c415-r375-chain-cross-file",
                new String[][] {
                    { "r375_sink.c", DECL
                        + "void r375_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n" },
                    { "r375_mid.c", DECL
                        + "void r375_sink(char *data);\n"
                        + "void r375_mid(char *data) {\n"
                        + "  r375_sink(data);\n"
                        + "}\n" },
                    { "r375_caller.c", DECL
                        + caller("r375_caller", true,
                                "void r375_mid(char *data);\n") },
                }, 1, "r375_caller",
                new String[][] {
                    { "r375_sink_quiet.c", DECL
                        + "void r375_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n" },
                    { "r375_mid_quiet.c", DECL
                        + "void r375_sink(char *data);\n"
                        + "void r375_mid(char *data) {\n"
                        + "  r375_sink(data);\n"
                        + "}\n" },
                    { "r375_caller_quiet.c", DECL
                        + caller("r375_caller", false,
                                "void r375_mid(char *data);\n") },
                }, 0));

        // ── the released parameter is the SECOND one ─────────────────
        // The middle function passes its second parameter on, so the
        // release has to be mapped back by the POSITION - a mapping that
        // went by the name would answer the first parameter, and the
        // caller's first argument is a different block.
        out.add(new Cell("c415-r375-chain-second-parameter",
                new String[][] {
                    { "r375_second.c", DECL
                        + "static void r375_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n"
                        + "static void r375_mid(char *other, char *data) {\n"
                        + "  r375_sink(data);\n"
                        + "}\n"
                        + "void r375_caller() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  char *other = (char *)malloc(10);\n"
                        + "  free(data);\n"
                        + "  r375_mid(other, data);\n"
                        + "}\n" },
                }, 1, "r375_caller",
                new String[][] {
                    { "r375_second_quiet.c", DECL
                        + "static void r375_sink(char *data) {\n"
                        + "  free(data);\n"
                        + "}\n"
                        + "static void r375_mid(char *other, char *data) {\n"
                        + "  r375_sink(data);\n"
                        + "}\n"
                        + "void r375_caller() {\n"
                        + "  char *data = (char *)malloc(100);\n"
                        + "  char *other = (char *)malloc(10);\n"
                        + "  r375_mid(other, data);\n"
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
