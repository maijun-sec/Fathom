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
 * R379: the release summary reads the ORIGIN of the released value.
 *
 * <p>The caller hands over the ADDRESS of its pointer, and the callee
 * reads the block out of it, into a local, and releases the local:</p>
 *
 * <pre>
 *   void badSink(char **dataPtr) {
 *       char *data = *dataPtr;     // the corpus shape: a copy of a load
 *       free(data);
 *   }
 *   void bad() {
 *       char *data;
 *       data = (char *)malloc(100);
 *       free(data);                 // the first release
 *       badSink(&data);             // the second one, through the address
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 63 shape ("pointer to data passed
 * from one function to another in different source files"), and flow 64
 * is the same shape with a {@code void *} and a cast.</p>
 *
 * <p>The summary used to read the PLACE the released value sits in, and
 * a copy is a place of its own - so the walk stopped at the local and
 * the summary said nothing at all.  But the summary does not ask where
 * the value sits; it asks WHICH PARAMETER the release reaches.  The
 * value a copy carries is the source's value, so the summary has to
 * read the ORIGIN: the shared reader already knows it, and the two
 * sides of the call then spell the release the same way.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r379-local-copy} - the corpus flow 63 shape, and its
 *       TWIN: the same code with a callee that reads the value and
 *       releases nothing;</li>
 *   <li>{@code c415-r379-void-pointer} - the corpus flow 64 shape, where
 *       the void pointer is cast before it is read through;</li>
 *   <li>{@code c415-r379-cross-file} - the corpus flow 63 shape, where
 *       the callee is in another translation unit;</li>
 *   <li>{@code c415-r379-parameter-copy} - the callee copies the
 *       parameter itself - no dereference - and releases the copy.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the callee
 * releases nothing, or the caller does not release the block.  Either
 * way the block is released once, and there is no double free.</p>
 */
public final class R379MatrixCases {

    private R379MatrixCases() { }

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
     * The callee of flow 63: it reads the block out of the pointer it
     * was given, into a local, and releases the local.
     *
     * @param name     the callee's name
     * @param releases whether the callee releases what it read
     * @return the source of the callee
     */
    private static String sink63(String name, boolean releases) {
        return "void " + name + "(char **dataPtr)\n"
                + "{\n"
                + "    char *data = *dataPtr;\n"
                + (releases ? "    free(data);\n" : "    (void)data;\n")
                + "}\n";
    }

    /**
     * The callee of flow 64: the void pointer is cast to the pointer of
     * a pointer before it is read through.
     *
     * @param name     the callee's name
     * @param releases whether the callee releases what it read
     * @return the source of the callee
     */
    private static String sink64(String name, boolean releases) {
        return "void " + name + "(void *dataVoidPtr)\n"
                + "{\n"
                + "    char **dataPtr = (char **)dataVoidPtr;\n"
                + "    char *data = (*dataPtr);\n"
                + (releases ? "    free(data);\n" : "    (void)data;\n")
                + "}\n";
    }

    /**
     * The caller: it releases the block and then hands the ADDRESS of
     * its pointer over.
     *
     * @param name    the caller's name
     * @param decl    the declaration of the callee
     * @param releases whether the caller releases the block itself
     * @return the source of the caller
     */
    private static String caller(String name, String decl, boolean releases) {
        return decl
                + "void " + name + "()\n"
                + "{\n"
                + "    char *data;\n"
                + "    data = NULL;\n"
                + "    data = (char *)malloc(100);\n"
                + (releases ? "    free(data);\n" : "")
                + "    r379_sink(&data);\n"
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the callee reads the block out and releases the copy ─────
        // The twin: the same code with a callee that releases nothing -
        // the block is released once.
        out.add(new Cell("c415-r379-local-copy",
                new String[][] {
                    { "r379_local.c", DECL
                        + sink63("r379_sink", true)
                        + caller("r379_caller", "", true) },
                }, 1, "r379_caller",
                new String[][] {
                    { "r379_local_quiet.c", DECL
                        + sink63("r379_sink", false)
                        + caller("r379_caller", "", true) },
                }, 0));

        // ── the void pointer is cast before it is read through ───────
        // The corpus flow 64 shape: the cast is one more link in the
        // chain, and the chain has to be followed through it.
        out.add(new Cell("c415-r379-void-pointer",
                new String[][] {
                    { "r379_void.c", DECL
                        + sink64("r379_sink", true)
                        + caller("r379_caller", "", true) },
                }, 1, "r379_caller",
                new String[][] {
                    { "r379_void_quiet.c", DECL
                        + sink64("r379_sink", false)
                        + caller("r379_caller", "", true) },
                }, 0));

        // ── the callee is in another translation unit ─────────────────
        // The caller hands over the address of its own pointer, and the
        // callee is in another unit: the summary has to cross the file
        // boundary.
        out.add(new Cell("c415-r379-cross-file",
                new String[][] {
                    { "r379_sink.c", DECL + sink63("r379_sink", true) },
                    { "r379_crossfile.c", DECL
                        + caller("r379_caller",
                                "void r379_sink(char **dataPtr);\n", true) },
                }, 1, "r379_caller",
                new String[][] {
                    { "r379_sink.c", DECL + sink63("r379_sink", true) },
                    { "r379_crossfile_quiet.c", DECL
                        + caller("r379_caller",
                                "void r379_sink(char **dataPtr);\n", false) },
                }, 0));

        // ── the callee copies the parameter and releases the copy ────
        // No dereference at all: the copy carries the parameter's own
        // value, and the summary has to say so.
        out.add(new Cell("c415-r379-parameter-copy",
                new String[][] {
                    { "r379_copy.c", DECL
                        + "void r379_sink(char *data)\n"
                        + "{\n"
                        + "    char *copy = data;\n"
                        + "    free(copy);\n"
                        + "}\n"
                        + "void r379_caller()\n"
                        + "{\n"
                        + "    char *data;\n"
                        + "    data = NULL;\n"
                        + "    data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    r379_sink(data);\n"
                        + "}\n" },
                }, 1, "r379_caller",
                new String[][] {
                    { "r379_copy_quiet.c", DECL
                        + "void r379_sink(char *data)\n"
                        + "{\n"
                        + "    char *copy = data;\n"
                        + "    (void)copy;\n"
                        + "}\n"
                        + "void r379_caller()\n"
                        + "{\n"
                        + "    char *data;\n"
                        + "    data = NULL;\n"
                        + "    data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    r379_sink(data);\n"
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
