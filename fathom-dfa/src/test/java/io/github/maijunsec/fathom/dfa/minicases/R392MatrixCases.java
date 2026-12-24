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

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R392: the capability matrix, seventy-eighth edition - the null-unsafe
 * parameter summary is a fixed point over the call graph.
 *
 * <p>The null-pointer checker answers a question at the CALL SITE: is the
 * argument null here, and does the callee dereference that parameter?  The
 * second half of the question comes from a summary - for every function, the
 * parameters it dereferences - and the summary was built from the function's
 * own body only.</p>
 *
 * <p>So a function that only PASSES a parameter on is not in the summary, and
 * a chain of two, three and four functions - and of as many FILES - is
 * invisible:</p>
 *
 * <pre>
 *   void bad(void)        { char *d = 0;        mid(d); }   // the null is here
 *   void mid(char *d)     {                     sink(d); }   // nothing is dereferenced
 *   void sink(char *d)    {                     use(d[0]); } // the deref is here
 * </pre>
 *
 * <p>The middle function dereferences nothing, so the summary says the middle
 * function is safe, so the call that carries the null is not a defect in the
 * summary's eyes - and the whole chain is silent.  The summary has to be a
 * fixed point instead: a function is null-unsafe at a parameter when it hands
 * that parameter to a callee that is null-unsafe at the position it hands it
 * over.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r392-two-hop} - the shape above: one function in between,
 *       across three files.</li>
 *   <li>{@code c476-r392-three-hop} - two functions in between, across four
 *       files.</li>
 *   <li>{@code c476-r392-one-hop} - the CONTROL: the caller hands the null
 *       straight to the function that dereferences it.  That shape worked
 *       before the round, and the cell pins that the fix does not change
 *       it.</li>
 * </ul>
 *
 * <p>Every reporting half carries TWO callers: one that hands over a null and
 * one that hands over a good pointer.  The count of the reporting half
 * therefore pins the good caller as well - a report on it would make the
 * count two.</p>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code with
 * the leaf checking the pointer before it dereferences it.  The guard at the
 * leaf is what silences the whole chain, and that is the Juliet "goodB2G"
 * variant.</p>
 */
public final class R392MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function the finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction,
                        String[][] quietFiles, int quietCount) { }

    private R392MatrixCases() { }

    /** The function every cell's finding has to sit on. */
    private static final String FN = "r392_bad";

    /** The declarations every C unit shares. */
    private static final String DECL =
            "extern void useChar(char c);\n";

    /** A leaf that dereferences its parameter. */
    private static final String LEAF =
            DECL
            + "void %s(char *data)\n"
            + "{\n"
            + "    useChar(data[0]);\n"
            + "}\n";

    /** The same leaf, but it checks the pointer first. */
    private static final String LEAF_GUARDED =
            DECL
            + "void %s(char *data)\n"
            + "{\n"
            + "    if (data != 0)\n"
            + "    {\n"
            + "        useChar(data[0]);\n"
            + "    }\n"
            + "}\n";

    /**
     * A caller that hands over a null pointer.
     *
     * @param callee the name of the function it calls
     * @param name  the name of the caller
     */
    private static String nullCaller(String callee, String name) {
        return "extern void " + callee + "(char *data);\n"
            + "void " + name + "(void)\n"
            + "{\n"
            + "    char *data = 0;\n"
            + "    " + callee + "(data);\n"
            + "}\n";
    }

    /**
     * A caller that hands over a good pointer.
     *
     * @param callee the name of the function it calls
     * @param name  the name of the caller
     */
    private static String okCaller(String callee, String name) {
        return "extern void " + callee + "(char *data);\n"
            + "void " + name + "(void)\n"
            + "{\n"
            + "    char *data = \"Good\";\n"
            + "    " + callee + "(data);\n"
            + "}\n";
    }

    /**
     * A function that only passes its parameter on.
     *
     * @param callee the name of the function it calls
     * @param name  the name of the passer
     */
    private static String passer(String callee, String name) {
        return "extern void " + callee + "(char *data);\n"
            + "void " + name + "(char *data)\n"
            + "{\n"
            + "    " + callee + "(data);\n"
            + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── one function in between, across three files ─────────────
        out.add(new Cell("c476-r392-two-hop",
                new String[][] {
                    { "r392_two_bad.c", nullCaller("r392_two_mid", FN) },
                    { "r392_two_ok.c", okCaller("r392_two_mid", "r392_ok") },
                    { "r392_two_mid.c", passer("r392_two_sink", "r392_two_mid") },
                    { "r392_two_sink.c", String.format(LEAF, "r392_two_sink") },
                }, 1, FN,
                new String[][] {
                    { "r392_two_bad.c", nullCaller("r392_two_mid", FN) },
                    { "r392_two_ok.c", okCaller("r392_two_mid", "r392_ok") },
                    { "r392_two_mid.c", passer("r392_two_sink", "r392_two_mid") },
                    { "r392_two_sink.c",
                            String.format(LEAF_GUARDED, "r392_two_sink") },
                }, 0));

        // ── two functions in between, across four files ─────────────
        out.add(new Cell("c476-r392-three-hop",
                new String[][] {
                    { "r392_three_bad.c", nullCaller("r392_three_mid", FN) },
                    { "r392_three_ok.c", okCaller("r392_three_mid", "r392_ok") },
                    { "r392_three_mid.c",
                            passer("r392_three_mid2", "r392_three_mid") },
                    { "r392_three_mid2.c",
                            passer("r392_three_sink", "r392_three_mid2") },
                    { "r392_three_sink.c",
                            String.format(LEAF, "r392_three_sink") },
                }, 1, FN,
                new String[][] {
                    { "r392_three_bad.c", nullCaller("r392_three_mid", FN) },
                    { "r392_three_ok.c", okCaller("r392_three_mid", "r392_ok") },
                    { "r392_three_mid.c",
                            passer("r392_three_mid2", "r392_three_mid") },
                    { "r392_three_mid2.c",
                            passer("r392_three_sink", "r392_three_mid2") },
                    { "r392_three_sink.c",
                            String.format(LEAF_GUARDED, "r392_three_sink") },
                }, 0));

        // ── the control: the caller hands the null straight over ────
        out.add(new Cell("c476-r392-one-hop",
                new String[][] {
                    { "r392_one_bad.c", nullCaller("r392_one_sink", FN) },
                    { "r392_one_ok.c", okCaller("r392_one_sink", "r392_ok") },
                    { "r392_one_sink.c",
                            String.format(LEAF, "r392_one_sink") },
                }, 1, FN,
                new String[][] {
                    { "r392_one_bad.c", nullCaller("r392_one_sink", FN) },
                    { "r392_one_ok.c", okCaller("r392_one_sink", "r392_ok") },
                    { "r392_one_sink.c",
                            String.format(LEAF_GUARDED, "r392_one_sink") },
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
                    "CWE-476", NullPtrDereferenceChecker.class)
                    .expect(c.reportCount())
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-476", NullPtrDereferenceChecker.class)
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
                    "CWE-476", NullPtrDereferenceChecker.class)
                    .expect(0);
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-476", NullPtrDereferenceChecker.class)
                    .expect(0);
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
