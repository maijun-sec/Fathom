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
 * R380: the caller's own store names the variable the callee releases.
 *
 * <p>The caller puts the block into a PLACE - an element of an array, a
 * member of a struct - and hands the container over; the callee reads
 * the place out and releases it:</p>
 *
 * <pre>
 *   void badSink(char *dataArray[]) {
 *       char *data = dataArray[2];
 *       free(data);
 *   }
 *   void bad() {
 *       char *data = (char *)malloc(100);
 *       free(data);                 // the first release
 *       dataArray[2] = data;        // the block goes into the place
 *       badSink(dataArray);         // the second release, through the place
 *   }
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 66 shape ("data passed as an
 * argument in an array"), and flow 67 is the same shape with a struct
 * member.</p>
 *
 * <p>The release summary already says "the parameter's element 2" - the
 * two sides of the call agree on the place.  What was missing is the
 * step from the place to the VALUE: the caller put a value there, and
 * that value is what the callee releases.  So the release is the
 * caller's own variable, and the caller's own release of that variable
 * is the second release of one block.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r380-array-element} - the corpus flow 66 shape, and
 *       its TWIN: the caller puts a DIFFERENT block into the element, so
 *       the callee releases that one and the caller's own release is
 *       not a second release of the same block;</li>
 *   <li>{@code c415-r380-struct-member} - the corpus flow 67 shape, where
 *       the place is a member of a struct that is passed BY VALUE;</li>
 *   <li>{@code c415-r380-cross-file} - the corpus flow 66 shape, where
 *       the callee is in another translation unit;</li>
 *   <li>{@code c415-r380-second-parameter} - the array is the SECOND
 *       parameter, so the binding has to use the position.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the element holds
 * another block, or the caller does not release its own.  Either way the
 * block is released once, and there is no double free.</p>
 */
public final class R380MatrixCases {

    private R380MatrixCases() { }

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
     * The callee of flow 66: it reads the block out of the element and
     * releases it.
     *
     * @param name    the callee's name
     * @param head    what comes before the parameter
     * @param index   the element it reads
     * @return the source of the callee
     */
    private static String sink(String name, String head, String index) {
        return "void " + name + "(" + head + "char *dataArray[])\n"
                + "{\n"
                + "    char *data = dataArray[" + index + "];\n"
                + "    free(data);\n"
                + "}\n";
    }

    /**
     * The caller: it releases the block, puts it into the element and
     * hands the array over.
     *
     * @param name    the caller's name
     * @param decl    the declaration of the callee
     * @param head    what comes before the array argument
     * @param other   whether another block goes into the element
     * @param releases whether the caller releases its own block
     * @return the source of the caller
     */
    private static String caller(String name, String decl, String head,
                                 boolean other, boolean releases) {
        return decl
                + "void " + name + "()\n"
                + "{\n"
                + "    char *data;\n"
                + (other ? "    char *other;\n" : "")
                + "    char *dataArray[5];\n"
                + "    data = (char *)malloc(100);\n"
                + (other ? "    other = (char *)malloc(100);\n" : "")
                + (releases ? "    free(data);\n" : "")
                + "    dataArray[2] = " + (other ? "other" : "data") + ";\n"
                + "    r380_sink(" + head + "dataArray);\n"
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the block sits in an array element ───────────────────────
        // The twin: the caller puts ANOTHER block into the element, so
        // the callee releases that one and the caller's own release is
        // not a second release of the same block.
        out.add(new Cell("c415-r380-array-element",
                new String[][] {
                    { "r380_array.c", DECL
                        + sink("r380_sink", "", "2")
                        + caller("r380_caller", "", "", false, true) },
                }, 1, "r380_caller",
                new String[][] {
                    { "r380_array_quiet.c", DECL
                        + sink("r380_sink", "", "2")
                        + caller("r380_caller", "", "", true, true) },
                }, 0));

        // ── the block sits in a member of a struct ───────────────────
        // The struct is passed BY VALUE: the callee gets a copy of it,
        // and the member still holds the block.
        out.add(new Cell("c415-r380-struct-member",
                new String[][] {
                    { "r380_struct.c", DECL
                        + "struct twoInts { int a; int b; };\n"
                        + "struct holder { struct twoInts *first; };\n"
                        + "void r380_sink(struct holder myStruct)\n"
                        + "{\n"
                        + "    struct twoInts *data = myStruct.first;\n"
                        + "    free(data);\n"
                        + "}\n"
                        + "void r380_caller()\n"
                        + "{\n"
                        + "    struct twoInts *data;\n"
                        + "    struct holder myStruct;\n"
                        + "    data = (struct twoInts *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    myStruct.first = data;\n"
                        + "    r380_sink(myStruct);\n"
                        + "}\n" },
                }, 1, "r380_caller",
                new String[][] {
                    { "r380_struct_quiet.c", DECL
                        + "struct twoInts { int a; int b; };\n"
                        + "struct holder { struct twoInts *first; };\n"
                        + "void r380_sink(struct holder myStruct)\n"
                        + "{\n"
                        + "    struct twoInts *data = myStruct.first;\n"
                        + "    free(data);\n"
                        + "}\n"
                        + "void r380_caller()\n"
                        + "{\n"
                        + "    struct twoInts *data;\n"
                        + "    struct holder myStruct;\n"
                        + "    data = (struct twoInts *)malloc(100);\n"
                        + "    myStruct.first = data;\n"
                        + "    r380_sink(myStruct);\n"
                        + "}\n" },
                }, 0));

        // ── the callee is in another translation unit ─────────────────
        out.add(new Cell("c415-r380-cross-file",
                new String[][] {
                    { "r380_sink.c", DECL + sink("r380_sink", "", "2") },
                    { "r380_crossfile.c", DECL
                        + caller("r380_caller",
                                "void r380_sink(char *dataArray[]);\n",
                                "", false, true) },
                }, 1, "r380_caller",
                new String[][] {
                    { "r380_sink.c", DECL + sink("r380_sink", "", "2") },
                    { "r380_crossfile_quiet.c", DECL
                        + caller("r380_caller",
                                "void r380_sink(char *dataArray[]);\n",
                                "", false, false) },
                }, 0));

        // ── the array is the SECOND parameter ─────────────────────────
        // The binding has to use the position: the first argument is a
        // different thing.
        out.add(new Cell("c415-r380-second-parameter",
                new String[][] {
                    { "r380_second.c", DECL
                        + sink("r380_sink", "int flag, ", "2")
                        + caller("r380_caller",
                                "void r380_sink(int flag, char *dataArray[]);\n",
                                "0, ", false, true) },
                }, 1, "r380_caller",
                new String[][] {
                    { "r380_second_quiet.c", DECL
                        + sink("r380_sink", "int flag, ", "2")
                        + caller("r380_caller",
                                "void r380_sink(int flag, char *dataArray[]);\n",
                                "0, ", false, false) },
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
