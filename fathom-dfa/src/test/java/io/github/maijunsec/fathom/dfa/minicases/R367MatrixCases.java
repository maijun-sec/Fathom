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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;

/**
 * R367: a member call reaches the override its receiver's class owns, so
 * the CALLER decides the verdict.
 *
 * <pre>
 *   void r367_badPath() {
 *       int data = r367_read();             // nobody can bound this
 *       r367_base *object = new r367_bad;
 *       object-&gt;action(data);
 *   }
 *   void r367_goodPath() {
 *       int data = 2;                       // a small, safe number
 *       r367_base *object = new r367_good;
 *       object-&gt;action(data);
 *   }
 * </pre>
 *
 * <p>The two overrides share the METHOD name, and their bodies are the
 * same shape - so the difference between the two verdicts is not in the
 * method at all, it is in the value the caller hands over.  A call site
 * names the method, so a lookup by that name cannot tell the two
 * overrides apart: the first definition of that name in the program
 * wins, and EVERY call site lands on it.</p>
 *
 * <p>That is not a small imprecision.  The cross-function constant
 * propagation reads the callee's parameters, so the definition that won
 * the lottery receives the arguments of all the callers - the dirty one
 * and the safe one - and the other overrides receive none at all.  The
 * safe caller's constant then silences the override the program never
 * runs, and the override the program DOES run is judged as if the
 * caller had handed over something nobody can bound.  The defect is
 * reported against the wrong class.</p>
 *
 * <p>The receiver's class says which definition runs, and that is what
 * the call is now resolved by.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c190-r367-member-dispatch} - the older lowering, the one
 *       the product gets;</li>
 *   <li>{@code c190-r367-member-dispatch-r88a1} - the R88A-1 lowering,
 *       the one the Juliet corpus is measured with; its verdict has to
 *       be the same.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the caller's
 * value is a small, safe number instead of one nobody can bound.  The
 * twins are also the guard against a dispatch that reaches every
 * override: such a dispatch would report the good override in the
 * quiet half too.</p>
 */
public final class R367MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportMessage  the message a finding has to carry
     * @param reportFunction the function a finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     * @param memberCallName the member call keeps its method name
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, int reportCount, String reportMessage,
                        String reportFunction,
                        String[] quietFiles, int quietCount,
                        boolean memberCallName) { }

    private R367MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int r367_read(void);\n"
            + "extern void r367_print_bad(int v);\n"
            + "extern void r367_print_good(int v);\n";

    /** The base class and the two classes that derive from it. */
    private static final String CLASSES =
            "class r367_base {\n"
            + "public:\n"
            + "  virtual void action(int data) = 0;\n"
            + "};\n"
            + "class r367_bad : public r367_base {\n"
            + "public:\n"
            + "  void action(int data);\n"
            + "};\n"
            + "class r367_good : public r367_base {\n"
            + "public:\n"
            + "  void action(int data);\n"
            + "};\n";

    /** The bad override: it adds one to a value nobody can bound. */
    private static final String BAD_OVERRIDE =
            "void r367_bad::action(int data) {\n"
            + "  int result = data + 1;\n"
            + "  r367_print_bad(result);\n"
            + "}\n";

    /** The good override: the same shape, a different sink. */
    private static final String GOOD_OVERRIDE =
            "void r367_good::action(int data) {\n"
            + "  int result = data + 1;\n"
            + "  r367_print_good(result);\n"
            + "}\n";

    /**
     * The caller of the bad override: it hands over a value nobody can
     * bound.
     */
    private static final String CALLER_BAD =
            "void r367_badPath() {\n"
            + "  int data = r367_read();\n"
            + "  r367_base *object = new r367_bad;\n"
            + "  object->action(data);\n"
            + "}\n";

    /**
     * The caller of the bad override, fixed: it hands over a small,
     * safe number.
     */
    private static final String CALLER_BAD_FIXED =
            "void r367_badPath() {\n"
            + "  int data = 2;\n"
            + "  r367_base *object = new r367_bad;\n"
            + "  object->action(data);\n"
            + "}\n";

    /** The caller of the good override: it hands over a safe number. */
    private static final String CALLER_GOOD =
            "void r367_goodPath() {\n"
            + "  int data = 2;\n"
            + "  r367_base *object = new r367_good;\n"
            + "  object->action(data);\n"
            + "}\n";

    /**
     * The message the finding on the BAD override carries.
     *
     * <p>The message names the sink, and the two overrides have sinks of
     * their own - so the message says which override the finding landed
     * on.  That is what pins the verdict to the class the program
     * allocates, and not to the class that happened to be registered
     * first.</p>
     */
    private static final String MSG_BAD_SINK = "r367_print_bad";

    /** The function the finding has to sit on: the override. */
    private static final String OVERRIDE = "action";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The older lowering: the call goes through the member READ.
        out.add(cell("c190-r367-member-dispatch", "CWE-190",
                IntegerOverflowChecker.class,
                unit("r367bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r367good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                2, MSG_BAD_SINK, OVERRIDE,
                unit("r367bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD_FIXED,
                     "r367good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                0, false));

        // The R88A-1 lowering: the name is the callee and the receiver
        // is the call's receiver.  Its verdict has to be the same.
        out.add(cell("c190-r367-member-dispatch-r88a1", "CWE-190",
                IntegerOverflowChecker.class,
                unit("r367bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r367good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                2, MSG_BAD_SINK, OVERRIDE,
                unit("r367bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD_FIXED,
                     "r367good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                0, true));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .message(c.reportMessage())
                    .function(c.reportFunction());
            if (c.memberCallName()) report.memberCallName();
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            if (c.memberCallName()) quiet.memberCallName();
            for (String[] f : filesOf(c.quietFiles())) {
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
                    c.rule(), c.checker())
                    .expect(0);
            if (c.memberCallName()) report.memberCallName();
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(0);
            if (c.memberCallName()) quiet.memberCallName();
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, int reportCount,
                             String reportMessage, String reportFunction,
                             String[] quietFiles, int quietCount,
                             boolean memberCallName) {
        return new Cell(id, rule, checker, reportFiles, reportCount,
                reportMessage, reportFunction, quietFiles, quietCount,
                memberCallName);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
     */
    private static String[] unit(String... parts) {
        return parts;
    }

    /** Splits the flat list into the name/source pairs the builder takes. */
    private static String[][] filesOf(String[] flat) {
        String[][] out = new String[flat.length / 2][];
        for (int i = 0; i < out.length; i++) {
            out[i] = new String[] {flat[2 * i], flat[2 * i + 1]};
        }
        return out;
    }
}
