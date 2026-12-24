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
 * R382: the release travels through a file-scope object.
 *
 * <p>A caller that frees a block, stores the freed pointer into a
 * file-scope variable and calls a helper that reads the variable back
 * and frees it again releases that block twice:</p>
 *
 * <pre>
 *   char *g;
 *   static void badSink() {
 *       char *d = g;
 *       free(d);
 *   }
 *   void bad() {
 *       char *d = (char *)malloc(10);
 *       free(d);          // the first release
 *       g = d;            // the freed pointer goes into the global
 *       badSink();        // the sink reads it back and releases it again
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 45 shape ("data passed as a static
 * global variable from one function to another in the same source
 * file"), and flow 68 is the same shape with the variable shared by two
 * translation units.</p>
 *
 * <p>Two statements have to meet, and each side owns one of them: the
 * <em>caller</em> says "I put a released value into this file-scope
 * object", and the <em>callee</em> says "I release the content of that
 * file-scope object".  Neither statement is enough on its own - a
 * global that holds a fresh pointer is released once, and a sink that
 * does not release the global's content releases nothing.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r382-file-scope-global} - the corpus flow 45 shape,
 *       and its TWIN: the caller does not release the block, so the
 *       global holds a pointer that was not given back;</li>
 *   <li>{@code c415-r382-cross-file} - the corpus flow 68 shape, with
 *       the object in one translation unit and the sink in another;</li>
 *   <li>{@code c415-r382-copy-into-global} - the value that goes into
 *       the object is a COPY of the released one, and the copy carries
 *       what the source carried;</li>
 *   <li>{@code c415-r382-call-before-store} - the sink is called BEFORE
 *       the store, so it reads the old content and the two releases are
 *       of two different blocks.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed.</p>
 */
public final class R382MatrixCases {

    private R382MatrixCases() { }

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
     * The sink: it reads the file-scope object back and releases it.
     *
     * @param name     the sink's name
     * @param release  what the sink does with the value it read
     * @return the source of the sink
     */
    private static String sink(String name, String release) {
        return "void " + name + "()\n"
                + "{\n"
                + "    char *d = g;\n"
                + release
                + "}\n";
    }

    /**
     * The caller: it frees the block, stores it in the file-scope object
     * and calls the sink.
     *
     * @param name    the caller's name
     * @param sink    the sink it calls
     * @param release what the caller does with the block before storing it
     * @param copy    whether the stored value is a copy of the released one
     * @return the source of the caller
     */
    private static String caller(String name, String sink, String release,
            boolean copy) {
        return "void " + name + "()\n"
                + "{\n"
                + "    char *d = (char *)malloc(10);\n"
                + release
                + (copy ? "    char *e = d;\n"
                         + "    g = e;\n"
                       : "    g = d;\n")
                + "    " + sink + "();\n"
                + "}\n";
    }

    /** The file-scope object both sides share. */
    private static final String GLOBAL = "char *g;\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the object is in the same file ───────────────────────────
        // The twin: the caller does NOT release the block.
        out.add(new Cell("c415-r382-file-scope-global",
                new String[][] {
                    { "r382_global.c", DECL
                        + GLOBAL
                        + sink("r382_sink", "    free(d);\n")
                        + caller("r382_caller", "r382_sink", "    free(d);\n",
                                false) },
                }, 1, "r382_caller",
                new String[][] {
                    { "r382_global_quiet.c", DECL
                        + GLOBAL
                        + sink("r382_sink", "    free(d);\n")
                        + caller("r382_caller", "r382_sink", "", false) },
                }, 0));

        // ── the object is in another file ────────────────────────────
        // The corpus flow 68 shape.  The twin: the caller does NOT
        // release the block.
        out.add(new Cell("c415-r382-cross-file",
                new String[][] {
                    { "r382_caller.c", DECL
                        + "extern char *g;\n"
                        + "extern void r382_sink();\n"
                        + caller("r382_caller", "r382_sink", "    free(d);\n",
                                false) },
                    { "r382_sink.c", DECL
                        + "extern char *g;\n"
                        + sink("r382_sink", "    free(d);\n") },
                }, 1, "r382_caller",
                new String[][] {
                    { "r382_caller_quiet.c", DECL
                        + "extern char *g;\n"
                        + "extern void r382_sink();\n"
                        + caller("r382_caller", "r382_sink", "", false) },
                    { "r382_sink_quiet.c", DECL
                        + "extern char *g;\n"
                        + sink("r382_sink", "    free(d);\n") },
                }, 0));

        // ── the object holds a COPY of the released value ────────────
        // The copy carries what the source carried.  The twin: the
        // caller does NOT release the block.
        out.add(new Cell("c415-r382-copy-into-global",
                new String[][] {
                    { "r382_copy.c", DECL
                        + GLOBAL
                        + sink("r382_sink", "    free(d);\n")
                        + caller("r382_caller", "r382_sink", "    free(d);\n",
                                true) },
                }, 1, "r382_caller",
                new String[][] {
                    { "r382_copy_quiet.c", DECL
                        + GLOBAL
                        + sink("r382_sink", "    free(d);\n")
                        + caller("r382_caller", "r382_sink", "", true) },
                }, 0));

        // ── the sink is called BEFORE the store ──────────────────────
        // The sink reads the old content, so the two releases are of two
        // different blocks.  The twin: the store happens before the
        // call, and the sink reads the released pointer.
        out.add(new Cell("c415-r382-call-before-store",
                new String[][] {
                    { "r382_order.c", DECL
                        + GLOBAL
                        + sink("r382_sink", "    free(d);\n")
                        + "void r382_caller()\n"
                        + "{\n"
                        + "    char *d = (char *)malloc(10);\n"
                        + "    free(d);\n"
                        + "    g = d;\n"
                        + "    r382_sink();\n"
                        + "}\n" },
                }, 1, "r382_caller",
                new String[][] {
                    { "r382_order_quiet.c", DECL
                        + GLOBAL
                        + sink("r382_sink", "    free(d);\n")
                        + "void r382_caller()\n"
                        + "{\n"
                        + "    char *d = (char *)malloc(10);\n"
                        + "    free(d);\n"
                        + "    r382_sink();\n"
                        + "    g = d;\n"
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
