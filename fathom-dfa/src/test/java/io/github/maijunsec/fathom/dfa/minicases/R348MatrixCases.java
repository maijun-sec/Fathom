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
 * R348: the capability matrix, thirty-fifth edition - the taint chain
 * across a C++ member call.
 *
 * <p>The shape is the Juliet CWE-78 one: a caller reads into a buffer,
 * hands the buffer to a virtual method, and the method passes it to a
 * sink.  The chain crosses the C++ virtual dispatch boundary, and the
 * TAC has TWO lowerings for that boundary (see {@code MemberCalls}).</p>
 *
 * <p><b>Which one the program gets is a measurement fact, and the test
 * harness and the product differ.</b>  The Juliet runner turns the
 * R88A-1 one on for every test; the product's own entry point does not
 * ({@code TacDemo} builds a {@code MacroAugmentedParser} whose
 * {@code preserveMemberCallName} defaults to {@code false}).  The
 * taint side read only the R88A-1 one, so on the product's lowering the
 * call site was named after the TEMPORARY it calls through - a name that
 * names no function - and the chain died there.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r348-member-call-taint-crosses} - the older lowering,
 *       the one the product gets;</li>
 *   <li>{@code c78-r348-member-call-taint-crosses-r88a1} - the R88A-1
 *       lowering, which has to keep its verdict;</li>
 *   <li>{@code c78-r348-member-call-cross-file} - the caller in a
 *       translation unit of its own, so the chain has to cross the
 *       file boundary.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the caller hands
 * over a LITERAL instead of the tainted buffer, so no taint crosses the
 * member call.  (The twin differs in the SOURCE, not in the override:
 * the fallback exposure registers every parameter of a function that
 * contains a sink call, so an override that passes a literal to the sink
 * exposes its parameter too.)</p>
 */
public final class R348MatrixCases {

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

    private R348MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The base class and the two classes that derive from it. */
    private static final String CLASSES =
            "class r348_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r348_bad : public r348_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r348_good : public r348_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /** The bad override: it hands the buffer to the sink. */
    private static final String BAD_OVERRIDE =
            "void r348_bad::action(char *data) const {\n"
            + "  system(data);\n"
            + "}\n";

    /** The good override: it hands a LITERAL to the sink. */
    private static final String GOOD_OVERRIDE =
            "void r348_good::action(char *data) const {\n"
            + "  system(\"echo safe\");\n"
            + "}\n";

    /** The caller: it reads into a buffer and calls through a reference. */
    private static final String CALLER_BAD =
            "void badPath() {\n"
            + "  char buffer[64];\n"
            + "  read(3, buffer, 64);\n"
            + "  const r348_base &object = r348_bad();\n"
            + "  object.action(buffer);\n"
            + "}\n";

    /**
     * The quiet twin of the caller: it hands over a LITERAL, so no
     * taint crosses the member call.
     *
     * <p>The twin differs in the SOURCE, not in the override: the
     * fallback exposure registers every parameter of a function that
     * contains a sink call, so an override that passes a literal to
     * the sink exposes its parameter too - and a tainted caller that
     * reaches it is reported.  That is the corpus's own shape: the
     * Juliet good side hands over a fixed string.</p>
     *
     * <p>The tainted buffer stays in scope, so the ONE thing that
     * differs from the reporting half is the argument at the call
     * site.</p>
     */
    private static final String CALLER_GOOD =
            "void goodPath() {\n"
            + "  char buffer[64];\n"
            + "  read(3, buffer, 64);\n"
            + "  const r348_base &object = r348_bad();\n"
            + "  object.action(\"a fixed string\");\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The older lowering: the call goes through the member READ, and
        // the name and the receiver are one step further back.  The caller
        // lives in the override's translation unit.  The quiet twin hands
        // over a literal, so no taint crosses the call.
        out.add(cell("c78-r348-member-call-taint-crosses",
                "CWE-78", TaintChecker.class,
                unit("r348bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r348good.cpp", DECL + CLASSES + GOOD_OVERRIDE),
                "badPath",
                unit("r348bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_GOOD,
                     "r348good.cpp", DECL + CLASSES + GOOD_OVERRIDE),
                1, 0, false));

        // The R88A-1 lowering: the name is the callee and the receiver is
        // the call's receiver.  Its verdict has to be the same.
        out.add(cell("c78-r348-member-call-taint-crosses-r88a1",
                "CWE-78", TaintChecker.class,
                unit("r348bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r348good.cpp", DECL + CLASSES + GOOD_OVERRIDE),
                "badPath",
                unit("r348bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_GOOD,
                     "r348good.cpp", DECL + CLASSES + GOOD_OVERRIDE),
                1, 0, true));

        // The caller in a translation unit of its own: the chain has to
        // cross the file boundary.
        out.add(cell("c78-r348-member-call-cross-file",
                "CWE-78", TaintChecker.class,
                unit("r348bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r348good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r348caller.cpp", DECL + CLASSES + CALLER_BAD),
                "badPath",
                unit("r348bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r348good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r348caller.cpp", DECL + CLASSES + CALLER_GOOD),
                1, 0, false));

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
