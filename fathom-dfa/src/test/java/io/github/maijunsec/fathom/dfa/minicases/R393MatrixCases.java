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
 * R393: the capability matrix, seventy-ninth edition - the value BEHIND a
 * parameter.
 *
 * <p>The null-pointer checker already had a rule for the address shape: when
 * the caller hands over the ADDRESS of its own variable, the value behind the
 * callee's parameter is that variable, and a null variable makes the value
 * behind the parameter null.  The rule asks the callee which names it loads
 * out of its parameter - and the reader that answered only saw a load whose
 * address <em>was</em> the parameter.</p>
 *
 * <p>A {@code void *} parameter has to be cast before it can be read, so
 * every callee that takes one was invisible:</p>
 *
 * <pre>
 *   void sink(void *p) {
 *       char **pp = (char **)p;   // the copy
 *       char  *q  = *pp;          // the load is of the COPY
 *       use(q[0]);                // the deref
 *   }
 * </pre>
 *
 * <p>The reader is now the shared one, and it follows the copy chain: the
 * value behind the parameter is what the load produces, no matter how many
 * copies the callee made of the parameter on the way.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r393-address-cast} - the shape above: the callee casts
 *       the {@code void *} into a local and reads through the copy.</li>
 *   <li>{@code c476-r393-address-direct} - the CONTROL: the callee reads the
 *       parameter itself, with no copy in between.  That shape worked
 *       before the round, and the cell pins that the fix does not change
 *       it.</li>
 *   <li>{@code c476-r393-address-two-copies} - two copies in between: the
 *       walk follows the chain as far as it goes.</li>
 * </ul>
 *
 * <p>Every reporting half carries TWO callers: one that hands over a null and
 * one that hands over a good pointer.  The count of the reporting half
 * therefore pins the good caller as well - a report on it would make the
 * count two.</p>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code with
 * the callee checking the value before it dereferences it.</p>
 */
public final class R393MatrixCases {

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

    private R393MatrixCases() { }

    /** The function every cell's finding has to sit on. */
    private static final String FN = "r393_sink";

    /** The declarations every C unit shares. */
    private static final String DECL =
            "extern void useChar(char c);\n";

    /**
     * A caller that hands over the ADDRESS of its own variable.
     *
     * @param callee the name of the function it calls
     * @param name  the name of the caller
     * @param value the value the variable holds: {@code 0} or a string
     */
    private static String addressCaller(String callee, String name,
                                        String value) {
        return "extern void " + callee + "(void *p);\n"
            + "void " + name + "(void)\n"
            + "{\n"
            + "    char *data = " + value + ";\n"
            + "    " + callee + "(&data);\n"
            + "}\n";
    }

    /**
     * The callee of the address shape, with the number of copies the
     * parameter travels through.
     *
     * @param name     the name of the callee
     * @param copies   how many copies sit between the parameter and the load
     * @param guarded  whether the callee checks the value first
     */
    private static String addressSink(String name, int copies,
                                      boolean guarded) {
        StringBuilder sb = new StringBuilder();
        sb.append(DECL);
        sb.append("void ").append(name).append("(void *p)\n");
        sb.append("{\n");
        sb.append("    char **pp = (char **)p;\n");
        String last = "pp";
        for (int i = 1; i < copies; i++) {
            sb.append("    char **qq").append(i).append(" = ").append(last)
              .append(";\n");
            last = "qq" + i;
        }
        sb.append("    char *q = *").append(last).append(";\n");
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
     * The callee of the address shape, reading the parameter itself.
     *
     * @param name    the name of the callee
     * @param guarded whether the callee checks the value first
     */
    private static String directSink(String name, boolean guarded) {
        StringBuilder sb = new StringBuilder();
        sb.append(DECL);
        sb.append("void ").append(name).append("(char **pp)\n");
        sb.append("{\n");
        sb.append("    char *q = *pp;\n");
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

        // ── the shape the round is about: the callee COPIES the ─────
        // parameter into a local and reads through the copy.
        out.add(new Cell("c476-r393-address-cast",
                new String[][] {
                    { "r393_cast_bad.c",
                            addressCaller("r393_cast_sink", "r393_bad", "0") },
                    { "r393_cast_ok.c",
                            addressCaller("r393_cast_sink", "r393_ok", "\"Good\"") },
                    { "r393_cast_sink.c", addressSink("r393_cast_sink", 1, false) },
                }, 1, "r393_cast_sink",
                new String[][] {
                    { "r393_cast_bad.c",
                            addressCaller("r393_cast_sink", "r393_bad", "0") },
                    { "r393_cast_ok.c",
                            addressCaller("r393_cast_sink", "r393_ok", "\"Good\"") },
                    { "r393_cast_sink.c", addressSink("r393_cast_sink", 1, true) },
                }, 0));

        // ── the control: the callee reads the parameter itself ──────
        out.add(new Cell("c476-r393-address-direct",
                new String[][] {
                    { "r393_direct_bad.c",
                            addressCaller("r393_direct_sink", "r393_bad", "0") },
                    { "r393_direct_ok.c",
                            addressCaller("r393_direct_sink", "r393_ok", "\"Good\"") },
                    { "r393_direct_sink.c", directSink("r393_direct_sink", false) },
                }, 1, "r393_direct_sink",
                new String[][] {
                    { "r393_direct_bad.c",
                            addressCaller("r393_direct_sink", "r393_bad", "0") },
                    { "r393_direct_ok.c",
                            addressCaller("r393_direct_sink", "r393_ok", "\"Good\"") },
                    { "r393_direct_sink.c", directSink("r393_direct_sink", true) },
                }, 0));

        // ── two copies in between: the walk follows the chain ───────
        out.add(new Cell("c476-r393-address-two-copies",
                new String[][] {
                    { "r393_two_bad.c",
                            addressCaller("r393_two_sink", "r393_bad", "0") },
                    { "r393_two_ok.c",
                            addressCaller("r393_two_sink", "r393_ok", "\"Good\"") },
                    { "r393_two_sink.c", addressSink("r393_two_sink", 2, false) },
                }, 1, "r393_two_sink",
                new String[][] {
                    { "r393_two_bad.c",
                            addressCaller("r393_two_sink", "r393_bad", "0") },
                    { "r393_two_ok.c",
                            addressCaller("r393_two_sink", "r393_ok", "\"Good\"") },
                    { "r393_two_sink.c", addressSink("r393_two_sink", 2, true) },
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
