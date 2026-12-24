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
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R366: the receiver's class has to be CERTAIN, so a member call reaches
 * the override its receiver selects - and only that one.
 *
 * <pre>
 *   void badPath() {
 *       char *data = new char[100];          // the FIRST new temporary
 *       r366_base *object = new r366_bad;     // the SECOND new temporary
 *       object-&gt;action(data);
 *   }
 *   void goodPath() {
 *       char *data = (char *)malloc(100);
 *       r366_base *object = new r366_good;
 *       object-&gt;action(data);
 *   }
 * </pre>
 *
 * <p>The two {@code new} expressions in {@code badPath} are TEMPORARIES,
 * and the front end gives every temporary of a function the same BASE
 * name: {@code alloc_0} and {@code alloc_1} are both {@code alloc}.  A
 * walk that keys its answer by the base name therefore put both
 * allocations into ONE entry, and the entry held the type of the array
 * ({@code char[100]}) beside the class of the object.  The receiver's
 * class set then had two entries, so it never looked certain, so the
 * member call was recorded under the METHOD's plain name and reached
 * EVERY override - and the good override inherited the bad side's
 * allocation kind.</p>
 *
 * <p>The key is the VERSIONED name ({@code name_version}), because that
 * is what identifies a value.  With it, the receiver's class set holds
 * exactly one class, the call reaches exactly one override, and the
 * allocation kind of the argument stays with the caller that handed it
 * over.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c762-r366-receiver-class} - the older lowering, the one
 *       the product gets;</li>
 *   <li>{@code c762-r366-receiver-class-r88a1} - the R88A-1 lowering,
 *       the one the Juliet corpus is measured with; its verdict has to
 *       be the same.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one thing that decides the verdict changed - the bad
 * override releases the array the way its allocation asks for.  That is
 * also the guard against a dispatch that reaches every override: such a
 * dispatch would report the good override in the quiet half too.</p>
 */
public final class R366MatrixCases {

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

    private R366MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /** The base class and the two classes that derive from it. */
    private static final String CLASSES =
            "class r366_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) = 0;\n"
            + "};\n"
            + "class r366_bad : public r366_base {\n"
            + "public:\n"
            + "  void action(char *data);\n"
            + "};\n"
            + "class r366_good : public r366_base {\n"
            + "public:\n"
            + "  void action(char *data);\n"
            + "};\n";

    /** The bad override: it releases a C++ array with free(). */
    private static final String BAD_OVERRIDE =
            "void r366_bad::action(char *data) {\n"
            + "  free(data);\n"
            + "}\n";

    /** The bad override, fixed: the array is released the way it was made. */
    private static final String BAD_OVERRIDE_FIXED =
            "void r366_bad::action(char *data) {\n"
            + "  delete [] data;\n"
            + "}\n";

    /** The good override: it releases a C heap block with free(). */
    private static final String GOOD_OVERRIDE =
            "void r366_good::action(char *data) {\n"
            + "  free(data);\n"
            + "}\n";

    /**
     * The caller of the bad override: it hands over a C++ array.
     *
     * <p>There are TWO {@code new} expressions in this function, so the
     * temporaries share a base name - which is the shape the round is
     * about.</p>
     */
    private static final String CALLER_BAD =
            "void badPath() {\n"
            + "  char *data = new char[100];\n"
            + "  r366_base *object = new r366_bad;\n"
            + "  object->action(data);\n"
            + "}\n";

    /** The caller of the good override: it hands over a C heap block. */
    private static final String CALLER_GOOD =
            "void goodPath() {\n"
            + "  char *data = (char *)malloc(100);\n"
            + "  r366_base *object = new r366_good;\n"
            + "  object->action(data);\n"
            + "}\n";

    /** The message a C release of a C++ array carries. */
    private static final String MSG_FREE_ON_NEW =
            "free() called on C++ new/new[] allocation";

    /** The function the finding has to sit on: the override. */
    private static final String OVERRIDE = "action";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The older lowering: the call goes through the member READ.
        out.add(cell("c762-r366-receiver-class", "CWE-762",
                FreeNonHeapChecker.class,
                unit("r366bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r366good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                1, MSG_FREE_ON_NEW, OVERRIDE,
                unit("r366bad.cpp", DECL + CLASSES + BAD_OVERRIDE_FIXED + CALLER_BAD,
                     "r366good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                0, false));

        // The R88A-1 lowering: the name is the callee and the receiver
        // is the call's receiver.  Its verdict has to be the same.
        out.add(cell("c762-r366-receiver-class-r88a1", "CWE-762",
                FreeNonHeapChecker.class,
                unit("r366bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r366good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                1, MSG_FREE_ON_NEW, OVERRIDE,
                unit("r366bad.cpp", DECL + CLASSES + BAD_OVERRIDE_FIXED + CALLER_BAD,
                     "r366good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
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
