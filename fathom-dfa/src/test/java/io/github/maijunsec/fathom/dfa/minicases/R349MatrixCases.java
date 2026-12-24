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
 * R349: the capability matrix, thirty-sixth edition - the exposure
 * summary has to follow the RECEIVER's class.
 *
 * <p>The shape is a virtual method with two overrides.  One hands its
 * parameter to a taint sink; the other hands it to a helper that is not
 * a sink at all.  Two callers, one on each kind of object: the one on
 * the sink-bearing object has to be reported, the one on the other must
 * not.</p>
 *
 * <p><b>A summary read by NAME is a lottery.</b>  Every override of a
 * method shares the method's name, so a name-keyed lookup returns the
 * summary of whichever override was analysed last - and which one that
 * is depends on the order the program happened to be walked.  On the
 * lowering the product gets, the call carries no receiver at all, so
 * the lookup fell back to the name and the verdict followed the
 * order: the same program reported on the quiet caller and stayed
 * silent on the bad one.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r349-receiver-pins-summary} - the older lowering, the
 *       one the product gets, with the caller in a translation unit of
 *       its own;</li>
 *   <li>{@code c78-r349-receiver-pins-summary-same-file} - the same
 *       shape with the caller in the override's translation unit;</li>
 *   <li>{@code c78-r349-receiver-pins-summary-r88a1} - the R88A-1
 *       lowering, which already pins the receiver and has to keep its
 *       verdict.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the receiver is
 * the OTHER class, whose override does not hand its parameter to a
 * sink.</p>
 */
public final class R349MatrixCases {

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

    private R349MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The base class and the two classes that derive from it. */
    private static final String CLASSES =
            "class r349_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r349_bad : public r349_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r349_quiet : public r349_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /** The bad override: it hands the parameter to the sink. */
    private static final String BAD_OVERRIDE =
            "void r349_bad::action(char *data) const {\n"
            + "  system(data);\n"
            + "}\n";

    /** The quiet override: it hands the parameter to a helper. */
    private static final String QUIET_OVERRIDE =
            "void r349_quiet::action(char *data) const {\n"
            + "  r349_helper(data);\n"
            + "}\n";

    /** The helper: it is not a sink, so the chain dead-ends there. */
    private static final String HELPER =
            "void r349_helper(char *data) {\n"
            + "  data[0] = 'x';\n"
            + "}\n";

    /** The caller on the object whose override reaches the sink. */
    private static final String CALLER_BAD =
            "void badPath() {\n"
            + "  char buffer[64];\n"
            + "  read(3, buffer, 64);\n"
            + "  const r349_base &object = r349_bad();\n"
            + "  object.action(buffer);\n"
            + "}\n";

    /** The caller on the object whose override does not. */
    private static final String CALLER_QUIET =
            "void quietPath() {\n"
            + "  char buffer[64];\n"
            + "  read(3, buffer, 64);\n"
            + "  const r349_base &object = r349_quiet();\n"
            + "  object.action(buffer);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The older lowering: the call carries no receiver, so the
        // summary has to be found through the member READ.  The caller
        // lives in a translation unit of its own.
        out.add(cell("c78-r349-receiver-pins-summary",
                "CWE-78", TaintChecker.class,
                unit("r349bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r349quiet.cpp", DECL + CLASSES + QUIET_OVERRIDE + HELPER,
                     "r349caller.cpp", DECL + CLASSES + CALLER_BAD),
                "badPath",
                unit("r349bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r349quiet.cpp", DECL + CLASSES + QUIET_OVERRIDE + HELPER,
                     "r349caller.cpp", DECL + CLASSES + CALLER_QUIET),
                1, 0, false));

        // The same shape with the caller in the override's translation
        // unit: a different program, not a copy of the first one.
        out.add(cell("c78-r349-receiver-pins-summary-same-file",
                "CWE-78", TaintChecker.class,
                unit("r349bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r349quiet.cpp", DECL + CLASSES + QUIET_OVERRIDE + HELPER),
                "badPath",
                unit("r349bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_QUIET,
                     "r349quiet.cpp", DECL + CLASSES + QUIET_OVERRIDE + HELPER),
                1, 0, false));

        // The R88A-1 lowering: the call carries the receiver, so the
        // lookup already finds the class.  Its verdict has to stay.
        out.add(cell("c78-r349-receiver-pins-summary-r88a1",
                "CWE-78", TaintChecker.class,
                unit("r349bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r349quiet.cpp", DECL + CLASSES + QUIET_OVERRIDE + HELPER,
                     "r349caller.cpp", DECL + CLASSES + CALLER_BAD),
                "badPath",
                unit("r349bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r349quiet.cpp", DECL + CLASSES + QUIET_OVERRIDE + HELPER,
                     "r349caller.cpp", DECL + CLASSES + CALLER_QUIET),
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
