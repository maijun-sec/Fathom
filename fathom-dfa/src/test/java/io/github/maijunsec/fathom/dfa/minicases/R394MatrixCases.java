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
 * R394: the capability matrix, eightieth edition - a PLACE inside the object
 * the caller hands over.
 *
 * <p>The null-pointer checker knows two shapes of a call by now.  The first
 * one hands over the ADDRESS of the caller's own variable, so the value
 * BEHIND the callee's parameter is that variable.  The second one hands over
 * an OBJECT - an array, a struct - and the value the callee reads is a
 * PLACE INSIDE that object:</p>
 *
 * <pre>
 *   void bad(void)      { char *d = 0;          arr[2] = d; sink(arr); }
 *   void sink(char *a[]) { char *q = a[2];      use(q[0]); }
 * </pre>
 *
 * <p>The two sides of that call each know half of the story: the caller
 * knows it put a null into element 2, the callee knows it reads element 2
 * out of its parameter.  A defect that neither side can see alone is a
 * defect nobody reports - and the Juliet CWE-476 flow 66 and the CWE-690
 * flow 66 are made of exactly that shape, so the whole family was silent.</p>
 *
 * <p>A PLACE is a PATH, not a name: the caller fills element 2 and the
 * callee reads element 3, and nothing travels.  The second cell pins
 * that: the two halves differ in ONE thing - which element the caller
 * fills.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r394-array-element} - the shape above: the caller
 *       fills element 2 and the callee reads element 2.</li>
 *   <li>{@code c476-r394-array-mismatch} - the caller fills element 3 and
 *       the callee reads element 3 (reporting half), or the caller fills
 *       element 2 and the callee reads element 3 (quiet half).</li>
 *   <li>{@code c476-r394-array-local} - the CONTROL: the same store and
 *       the same read inside ONE function.  That shape worked before the
 *       round, and the cell pins that the fix does not change it.</li>
 * </ul>
 *
 * <p>Every reporting half carries TWO callers: one that fills the element
 * with a null and one that fills it with a good pointer.  The count of the
 * reporting half therefore pins the good caller as well - a report on it
 * would make the count two.</p>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code with
 * one thing changed - the callee checks the value before it dereferences
 * it, or the caller fills a different element.</p>
 */
public final class R394MatrixCases {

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

    private R394MatrixCases() { }

    /** The function the cross-function cells' finding has to sit on. */
    private static final String FN = "r394_arr_sink";

    /** The declarations every C unit shares. */
    private static final String DECL =
            "extern void useChar(char c);\n";

    /**
     * A caller that fills one element of an array and hands the array over.
     *
     * @param callee the name of the function it calls
     * @param name  the name of the caller
     * @param value the value the caller puts into the element: {@code 0} or
     *              a string
     * @param index the element the caller fills
     */
    private static String arrayCaller(String callee, String name,
                                      String value, int index) {
        return "extern void " + callee + "(char *arr[]);\n"
            + "void " + name + "(void)\n"
            + "{\n"
            + "    char *data = " + value + ";\n"
            + "    char *arr[4];\n"
            + "    arr[" + index + "] = data;\n"
            + "    " + callee + "(arr);\n"
            + "}\n";
    }

    /**
     * The callee of the array shape: it reads one element out of its
     * parameter.
     *
     * @param name    the name of the callee
     * @param index   the element the callee reads
     * @param guarded whether the callee checks the value first
     */
    private static String arraySink(String name, int index, boolean guarded) {
        StringBuilder sb = new StringBuilder();
        sb.append(DECL);
        sb.append("void ").append(name).append("(char *arr[])\n");
        sb.append("{\n");
        sb.append("    char *q = arr[").append(index).append("];\n");
        if (guarded) {
            sb.append("    if (q != 0)\n");
            sb.append("    {\n");
            sb.append("        useChar(q[0]);\n");
            sb.append("    }\n");
        } else {
            sb.append("    useChar(q[0]);\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The CONTROL: the store and the read inside one function.
     *
     * @param name    the name of the function
     * @param guarded whether it checks the value before it dereferences it
     */
    private static String localShape(String name, boolean guarded) {
        StringBuilder sb = new StringBuilder();
        sb.append(DECL);
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    char *data = 0;\n");
        sb.append("    char *arr[4];\n");
        sb.append("    arr[2] = data;\n");
        sb.append("    char *q = arr[2];\n");
        if (guarded) {
            sb.append("    if (q != 0)\n");
            sb.append("    {\n");
            sb.append("        useChar(q[0]);\n");
            sb.append("    }\n");
        } else {
            sb.append("    useChar(q[0]);\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape the round is about: the caller fills an element
        // and the callee reads that element.
        out.add(new Cell("c476-r394-array-element",
                new String[][] {
                    { "r394_arr_bad.c",
                            arrayCaller("r394_arr_sink", "r394_bad", "0", 2) },
                    { "r394_arr_ok.c",
                            arrayCaller("r394_arr_sink", "r394_ok", "\"Good\"", 2) },
                    { "r394_arr_sink.c", arraySink("r394_arr_sink", 2, false) },
                }, 1, FN,
                new String[][] {
                    { "r394_arr_bad.c",
                            arrayCaller("r394_arr_sink", "r394_bad", "0", 2) },
                    { "r394_arr_ok.c",
                            arrayCaller("r394_arr_sink", "r394_ok", "\"Good\"", 2) },
                    { "r394_arr_sink.c", arraySink("r394_arr_sink", 2, true) },
                }, 0));

        // ── the PLACE has to be the same one on both sides: the caller
        // fills element 3 and the callee reads element 3.
        out.add(new Cell("c476-r394-array-mismatch",
                new String[][] {
                    { "r394_arr_bad.c",
                            arrayCaller("r394_arr_sink", "r394_bad", "0", 3) },
                    { "r394_arr_ok.c",
                            arrayCaller("r394_arr_sink", "r394_ok", "\"Good\"", 3) },
                    { "r394_arr_sink.c", arraySink("r394_arr_sink", 3, false) },
                }, 1, FN,
                new String[][] {
                    // the caller fills element 2, the callee reads element 3
                    { "r394_arr_bad.c",
                            arrayCaller("r394_arr_sink", "r394_bad", "0", 2) },
                    { "r394_arr_ok.c",
                            arrayCaller("r394_arr_sink", "r394_ok", "\"Good\"", 2) },
                    { "r394_arr_sink.c", arraySink("r394_arr_sink", 3, false) },
                }, 0));

        // ── the CONTROL: the same shape inside ONE function.
        out.add(new Cell("c476-r394-array-local",
                new String[][] {
                    { "r394_arr_local.c", localShape("r394_local", false) },
                }, 1, "r394_local",
                new String[][] {
                    { "r394_arr_local.c", localShape("r394_local", true) },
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
}
