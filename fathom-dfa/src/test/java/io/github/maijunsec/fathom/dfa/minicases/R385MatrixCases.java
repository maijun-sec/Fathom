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

import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker;

/**
 * R385: the leak of a block that a callee handed back.
 *
 * <p>A callee that allocates a block and returns it hands the block to its
 * caller, and the caller owns it from then on:</p>
 *
 * <pre>
 *   char *source(char *data)
 *   {
 *       data = (char *)malloc(100);
 *       return data;
 *   }
 *   void bad()
 *   {
 *       char *data = 0;
 *       data = source(data);   // the block comes back
 *       // and is dropped here
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-401 flow 61 shape ("data returned from one
 * function to another in different source files").  The leak belongs to the
 * CALLER - the allocation point sits in the callee, the block belongs to
 * whoever holds it.</p>
 *
 * <p>The leak machinery knew the shape and still said nothing, for two
 * reasons.</p>
 *
 * <ul>
 *   <li>the caller's two versions of one name share the bare name, so the
 *       alias class of the block that came back also held the variable that
 *       went IN - and the call that took it as its argument looked like an
 *       escape of the block.  The caller said "the block escaped", and a
 *       block that escaped is not a leak;</li>
 *   <li>the summary asked only half the question "is this call an
 *       allocation that needs a free": it asked for the alloc family but not
 *       for the no-free-needed family, so a stack allocation that a callee
 *       handed back was taken for a heap block.</li>
 * </ul>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c401-r385-returned-block} - the corpus flow 61 shape, and its
 *       TWIN: the caller frees the block;</li>
 *   <li>{@code c401-r385-returned-stack-block} - the callee hands back a
 *       STACK block, and its TWIN: the callee hands back a heap block;</li>
 *   <li>{@code c401-r385-returned-block-cross-file} - the callee sits in
 *       another translation unit, and its TWIN: the caller frees the
 *       block;</li>
 *   <li>{@code c401-r385-returned-block-two-callers} - two callers of one
 *       callee, one of them drops the block, and its TWIN: both of them
 *       free it.</li>
 * </ul>
 */
public final class R385MatrixCases {

    private R385MatrixCases() { }

    /**
     * One cell: the shape that has to report and the twin that must not.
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
            + "extern void *malloc(unsigned long n);\n"
            + "extern void *alloca(unsigned long n);\n";

    /**
     * The callee: it allocates a block and hands it back.
     *
     * @param alloc the allocator it uses
     * @return the source of the callee
     */
    private static String source(String alloc) {
        return "char *r385_source(char *data)\n"
                + "{\n"
                + "    data = (char *)" + alloc + "(100);\n"
                + "    return data;\n"
                + "}\n";
    }

    /**
     * The caller: it takes the block back and does what it is told.
     *
     * @param name  the caller's name
     * @param after what the caller does with the block
     * @return the source of the caller
     */
    private static String caller(String name, String after) {
        return "void " + name + "(void)\n"
                + "{\n"
                + "    char *data = 0;\n"
                + "    data = r385_source(data);\n"
                + after
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the corpus flow 61 shape: the block comes back ──────────
        // The twin: the caller frees the block.
        out.add(new Cell("c401-r385-returned-block",
                new String[][] {
                    { "r385_returned.c", DECL
                        + source("malloc")
                        + caller("r385_bad", "") },
                }, 1, "r385_bad",
                new String[][] {
                    { "r385_returned_quiet.c", DECL
                        + source("malloc")
                        + caller("r385_bad", "    free(data);\n") },
                }, 0));

        // ── the callee hands back a STACK block ──────────────────────
        // A stack allocation is reclaimed when the frame returns, so it
        // is not a block the caller can lose.  The twin: the callee
        // hands back a heap block.
        out.add(new Cell("c401-r385-returned-stack-block",
                new String[][] {
                    { "r385_stack.c", DECL
                        + source("malloc")
                        + caller("r385_bad", "") },
                }, 1, "r385_bad",
                new String[][] {
                    { "r385_stack_quiet.c", DECL
                        + source("alloca")
                        + caller("r385_bad", "") },
                }, 0));

        // ── the callee sits in another translation unit ──────────────
        // The twin: the caller frees the block.
        out.add(new Cell("c401-r385-returned-block-cross-file",
                new String[][] {
                    { "r385_cross.c", DECL
                        + "char *r385_source(char *data);\n"
                        + caller("r385_bad", "") },
                    { "r385_cross_callee.c", DECL
                        + source("malloc") },
                }, 1, "r385_bad",
                new String[][] {
                    { "r385_cross_quiet.c", DECL
                        + "char *r385_source(char *data);\n"
                        + caller("r385_bad", "    free(data);\n") },
                    { "r385_cross_quiet_callee.c", DECL
                        + source("malloc") },
                }, 0));

        // ── two callers of one callee ────────────────────────────────
        // One of them drops the block, the other frees it: the finding
        // has to sit on the one that drops it.  The twin: both of them
        // free it.
        out.add(new Cell("c401-r385-returned-block-two-callers",
                new String[][] {
                    { "r385_two_callers.c", DECL
                        + source("malloc")
                        + caller("r385_bad", "")
                        + caller("r385_good", "    free(data);\n") },
                }, 1, "r385_bad",
                new String[][] {
                    { "r385_two_callers_quiet.c", DECL
                        + source("malloc")
                        + caller("r385_bad", "    free(data);\n")
                        + caller("r385_good", "    free(data);\n") },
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
                    "CWE-401", MemoryLeakChecker.class)
                    .expect(c.reportCount())
                    .message("is never freed")
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-401", MemoryLeakChecker.class)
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
                    "CWE-401", MemoryLeakChecker.class)
                    .expect(0);
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-401", MemoryLeakChecker.class)
                    .expect(0);
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
