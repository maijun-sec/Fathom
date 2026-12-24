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
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R351: the capability matrix, thirty-eighth edition - the summary has
 * to cover every override when the receiver's class is NOT known.
 *
 * <p>The shape: a virtual method with two overrides - one hands its
 * parameter to a taint sink, the other to a helper that is not a sink.
 * The receiver arrives as a PARAMETER, so the analysis cannot say which
 * class it is: the call can reach either override.</p>
 *
 * <p><b>The name-keyed entry is a lottery.</b>  Every override of a
 * method shares the method's name, so a lookup by name returns the
 * summary of whichever override was analysed last - and which one that
 * is depends on the order the program happened to be walked.  The SAME
 * program therefore reported the finding with one order of the
 * translation units and lost it with another.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r351-receiver-class-unknown} - the older lowering, the
 *       one the product gets;</li>
 *   <li>{@code c78-r351-receiver-class-unknown-order} - the same program
 *       with the two overrides under each other's NAMES: the verdict
 *       must not depend on the order the program is walked;</li>
 *   <li>{@code c78-r351-receiver-class-unknown-r88a1} - the R88A-1
 *       lowering, which has the same gap.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the program has
 * no override that reaches a sink, so no override can carry the value
 * into one.</p>
 *
 * <p>The two overrides live in translation units of their own: the IR
 * keys a function by its leaf name, so two overrides of the same method
 * in ONE unit collide and one of them never reaches the analysis.</p>
 */
public final class R351MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     * @param memberCallName the member call keeps its method name
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount,
                        boolean memberCallName) { }

    private R351MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The base class and the two classes that derive from it. */
    private static final String CLASSES =
            "class r351_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r351_sink : public r351_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r351_quiet : public r351_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /** The override that reaches the sink. */
    private static final String SINK_OVERRIDE =
            "void r351_sink::action(char *data) const {\n"
            + "  system(data);\n"
            + "}\n";

    /** The override that does not: it hands the parameter to a helper. */
    private static final String QUIET_OVERRIDE =
            "void r351_quiet::action(char *data) const {\n"
            + "  r351_helper(data);\n"
            + "}\n";

    /** The helper: it is not a sink, so the chain dead-ends there. */
    private static final String HELPER =
            "void r351_helper(char *data) {\n"
            + "  data[0] = 'x';\n"
            + "}\n";

    /** The caller: the receiver arrives as a parameter, so its class is
     *  not known. */
    private static final String CALLER =
            "void maybePath(const r351_base *object) {\n"
            + "  char buffer[64];\n"
            + "  read(3, buffer, 64);\n"
            + "  object->action(buffer);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The older lowering: the call carries no receiver, so the
        // receiver comes from the member READ.  The receiver is a
        // parameter, so its class is not known and the call can reach
        // either override.
        out.add(cell("c78-r351-receiver-class-unknown",
                "CWE-78", TaintChecker.class,
                unit("r351sink.cpp", DECL + CLASSES + SINK_OVERRIDE,
                     "r351quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r351caller.cpp", DECL + CLASSES + CALLER),
                "maybePath",
                unit("r351quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r351caller.cpp", DECL + CLASSES + CALLER),
                1, 0, false));

        // The same program with the two overrides under each other's
        // NAMES.  The verdict used to depend on which override the
        // name-keyed entry happened to hold - the one analysed last -
        // and that order depends on the unit names.  This arrangement
        // is the one that LOST the finding, so it is the one that has
        // to be pinned.
        out.add(cell("c78-r351-receiver-class-unknown-order",
                "CWE-78", TaintChecker.class,
                unit("r351sink.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r351quiet.cpp", DECL + CLASSES + SINK_OVERRIDE,
                     "r351caller.cpp", DECL + CLASSES + CALLER),
                "maybePath",
                unit("r351quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r351caller.cpp", DECL + CLASSES + CALLER),
                1, 0, false));

        // The R88A-1 lowering: the call carries the receiver, and a
        // parameter receiver has no class there either.
        out.add(cell("c78-r351-receiver-class-unknown-r88a1",
                "CWE-78", TaintChecker.class,
                unit("r351sink.cpp", DECL + CLASSES + SINK_OVERRIDE,
                     "r351quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r351caller.cpp", DECL + CLASSES + CALLER),
                "maybePath",
                unit("r351quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r351caller.cpp", DECL + CLASSES + CALLER),
                1, 0, true));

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
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             int reportCount, int quietCount,
                             boolean memberCallName) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount, memberCallName);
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
