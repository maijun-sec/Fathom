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
 * R350: the capability matrix, thirty-seventh edition - the summary has
 * to cover EVERY override the receiver can reach.
 *
 * <p>The shape: a virtual method with three classes deriving from it.
 * One override hands its parameter to a taint sink, the other two hand
 * it to a helper that is not a sink.  The caller holds a pointer that is
 * assigned one of two classes in two branches, so the receiver's class
 * is <em>not</em> certain.</p>
 *
 * <p><b>One class is not the answer.</b>  The call can reach either
 * override, so the summary has to be the union of the two.  Taking one
 * of them loses the other - and when the one that is taken is the
 * harmless one, the call is not reported even though the other
 * override reaches a sink.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r350-receiver-class-uncertain} - the older lowering,
 *       the one the product gets;</li>
 *   <li>{@code c78-r350-receiver-class-uncertain-order} - the same
 *       shape with the two branches swapped: the verdict must not
 *       depend on which class the analysis happens to see first;</li>
 *   <li>{@code c78-r350-receiver-class-uncertain-r88a1} - the R88A-1
 *       lowering, which has the same gap.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the class of the
 * second branch is the harmless one instead of the sink-bearing one, so
 * NEITHER of the two possible overrides reaches a sink.</p>
 *
 * <p>The three classes live in three translation units on purpose: the
 * IR keys a function by its leaf name, so two overrides of the same
 * method in ONE unit collide and one of them never reaches the
 * analysis.</p>
 */
public final class R350MatrixCases {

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

    private R350MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The base class and the three classes that derive from it. */
    private static final String CLASSES =
            "class r350_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r350_sink : public r350_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r350_quiet : public r350_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r350_calm : public r350_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /** The override that reaches the sink. */
    private static final String SINK_OVERRIDE =
            "void r350_sink::action(char *data) const {\n"
            + "  system(data);\n"
            + "}\n";

    /** An override that does not: it hands the parameter to a helper. */
    private static final String QUIET_OVERRIDE =
            "void r350_quiet::action(char *data) const {\n"
            + "  r350_helper(data);\n"
            + "}\n";

    /** The second harmless override. */
    private static final String CALM_OVERRIDE =
            "void r350_calm::action(char *data) const {\n"
            + "  r350_helper(data);\n"
            + "}\n";

    /** The helper: it is not a sink, so the chain dead-ends there. */
    private static final String HELPER =
            "void r350_helper(char *data) {\n"
            + "  data[0] = 'x';\n"
            + "}\n";

    /**
     * The caller: the pointer is assigned one of two classes in two
     * branches, so the receiver's class is not certain.
     *
     * @param first  the class of the first branch
     * @param second the class of the second branch
     */
    private static String caller(String first, String second) {
        return "void maybePath(int which) {\n"
                + "  char buffer[64];\n"
                + "  read(3, buffer, 64);\n"
                + "  const r350_base *object = 0;\n"
                + "  if (which) {\n"
                + "    object = new " + first + "();\n"
                + "  } else {\n"
                + "    object = new " + second + "();\n"
                + "  }\n"
                + "  object->action(buffer);\n"
                + "}\n";
    }

    /** The caller whose second branch may be the sink-bearing class. */
    private static final String CALLER_SINK =
            caller("r350_quiet", "r350_sink");

    /** The same caller with the branches swapped. */
    private static final String CALLER_SINK_FIRST =
            caller("r350_sink", "r350_quiet");

    /** The quiet twin: neither possible class reaches a sink. */
    private static final String CALLER_CALM =
            caller("r350_quiet", "r350_calm");

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The older lowering: the call carries no receiver, so the
        // receiver comes from the member READ.  One of the two possible
        // classes reaches a sink, so the call has to be reported.
        out.add(cell("c78-r350-receiver-class-uncertain",
                "CWE-78", TaintChecker.class,
                unit("r350sink.cpp", DECL + CLASSES + SINK_OVERRIDE,
                     "r350quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r350caller.cpp", DECL + CLASSES + CALLER_SINK),
                "maybePath",
                unit("r350quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r350calm.cpp", CLASSES + CALM_OVERRIDE,
                     "r350caller.cpp", DECL + CLASSES + CALLER_CALM),
                1, 0, false));

        // The same shape with the branches swapped: the class the
        // analysis sees first is the other one, and the verdict must
        // not depend on that.
        out.add(cell("c78-r350-receiver-class-uncertain-order",
                "CWE-78", TaintChecker.class,
                unit("r350sink.cpp", DECL + CLASSES + SINK_OVERRIDE,
                     "r350quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r350caller.cpp", DECL + CLASSES + CALLER_SINK_FIRST),
                "maybePath",
                unit("r350quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r350calm.cpp", CLASSES + CALM_OVERRIDE,
                     "r350caller.cpp", DECL + CLASSES + CALLER_CALM),
                1, 0, false));

        // The R88A-1 lowering: the call carries the receiver, and the
        // narrowing picks one of the two classes there too.
        out.add(cell("c78-r350-receiver-class-uncertain-r88a1",
                "CWE-78", TaintChecker.class,
                unit("r350sink.cpp", DECL + CLASSES + SINK_OVERRIDE,
                     "r350quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r350caller.cpp", DECL + CLASSES + CALLER_SINK),
                "maybePath",
                unit("r350quiet.cpp", CLASSES + QUIET_OVERRIDE + HELPER,
                     "r350calm.cpp", CLASSES + CALM_OVERRIDE,
                     "r350caller.cpp", DECL + CLASSES + CALLER_CALM),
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
