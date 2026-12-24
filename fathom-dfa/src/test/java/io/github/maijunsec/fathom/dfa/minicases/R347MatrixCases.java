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
 * R347: the capability matrix, thirty-fourth edition - a member call
 * that the front end lowered through a member READ.
 *
 * <p>The shape is the Juliet CWE-761 one: a caller allocates a heap
 * block and hands it to a virtual method, the method ADVANCES the
 * pointer and releases it.  The block is released at an offset -
 * CWE-761 - and the Juliet flows 81, 82, 83 and 84 were silent.</p>
 *
 * <p>The TAC has TWO lowerings for a member call:</p>
 *
 * <ul>
 *   <li>the R88A-1 one keeps the METHOD NAME as the callee and records
 *       the object as the call's receiver;</li>
 *   <li>the older one keeps the member READ and calls through it, so
 *       the name is one step further back: the ExtractValue that names
 *       the member and the aggregate it was read from.</li>
 * </ul>
 *
 * <p><b>Which one the program gets is a measurement fact, not a</p>
 * <p>detail.</b>  The Juliet runner turns the R88A-1 one on for every
 * test ({@code AbstractJulietTestRunner}), so the CORPUS never exercises
 * the older one.  The product's own entry point does not: {@code TacDemo}
 * builds a {@code MacroAugmentedParser} whose
 * {@code preserveMemberCallName} defaults to {@code false}, so the TAC a
 * user gets carries the older lowering.  A gap that only the older
 * lowering has is therefore invisible to every corpus number - it has to
 * be pinned by a case that asks for the older lowering explicitly.</p>

 * <p>An analysis that reads only one of them finds nothing on the other,
 * and the free side read only the first: the call site was recorded
 * under the name of the TEMPORARY the call goes through, so it reached
 * no function and the kind of the argument never arrived.  The shared
 * reader {@code MemberCalls} knows both lowerings, and the call site is
 * now recorded through it - under the method's name, and under the
 * receiver's class.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c761-r347-member-call-default-lowering} - the older
 *       lowering, the one the product gets;</li>
 *   <li>{@code c761-r347-member-call-r88a1-lowering} - the R88A-1
 *       lowering, which has to keep its verdict;</li>
 *   <li>{@code c761-r347-member-call-cross-file} - the caller in a
 *       translation unit of its own;</li>
 *   <li>{@code c762-r347-member-call-kind-crosses} - the ALLOCATION KIND
 *       of the argument crossing the member call: a method that deletes
 *       a {@code malloc} block is a CWE-762 mismatch, and the method
 *       cannot know the kind unless the call site hands it over.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, with the one thing that decides the verdict changed - the
 * receiver is the OTHER class, whose override walks the buffer with an
 * index, or the allocation is the matching one.  That is also the guard
 * against a dispatch that reaches every override: such a dispatch would
 * report the bad override in the quiet half too.</p>
 */
public final class R347MatrixCases {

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

    private R347MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /** The base class and the two classes that derive from it. */
    private static final String CLASSES =
            "class r347_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r347_bad : public r347_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r347_good : public r347_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /** The bad override: it advances the pointer and releases it. */
    private static final String BAD_OVERRIDE =
            "void r347_bad::action(char *data) const {\n"
            + "  for (; *data != '\\0'; data++) {\n"
            + "    break;\n"
            + "  }\n"
            + "  free(data);\n"
            + "}\n";

    /** The good override: it walks the buffer with an index. */
    private static final String GOOD_OVERRIDE =
            "void r347_good::action(char *data) const {\n"
            + "  for (int i = 0; data[i] != '\\0'; i++) {\n"
            + "    break;\n"
            + "  }\n"
            + "  free(data);\n"
            + "}\n";

    /** The caller: it allocates a heap block and calls through a reference. */
    private static final String CALLER_BAD =
            "void badPath() {\n"
            + "  char *data = (char *)malloc(100);\n"
            + "  const r347_base &object = r347_bad();\n"
            + "  object.action(data);\n"
            + "}\n";

    /** The caller of the good override. */
    private static final String CALLER_GOOD =
            "void goodPath() {\n"
            + "  char *data = (char *)malloc(100);\n"
            + "  const r347_base &object = r347_good();\n"
            + "  object.action(data);\n"
            + "}\n";

    /** The bad override: it deletes the array it was handed. */
    private static final String DELETE_ARRAY_OVERRIDE =
            "void r347_bad::action(char *data) const {\n"
            + "  delete[] data;\n"
            + "}\n";

    /** The caller: it hands a C heap block to the method. */
    private static final String CALLER_MALLOC_DELETE =
            "void badPath() {\n"
            + "  char *data = (char *)malloc(100);\n"
            + "  const r347_base &object = r347_bad();\n"
            + "  object.action(data);\n"
            + "}\n";

    /** The caller of the good twin: it hands a C++ array. */
    private static final String CALLER_NEW_ARRAY_DELETE =
            "void goodPath() {\n"
            + "  char *data = new char[100];\n"
            + "  const r347_base &object = r347_bad();\n"
            + "  object.action(data);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The older lowering: the call goes through the member READ, and
        // the name and the receiver are one step further back.  The
        // quiet twin calls the OTHER class, whose override walks the
        // buffer with an index.
        out.add(cell("c761-r347-member-call-default-lowering",
                "CWE-761", FreeNonHeapChecker.class,
                unit("r347bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r347good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                "action",
                unit("r347bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_GOOD,
                     "r347good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                1, 0, false));

        // The R88A-1 lowering: the name is the callee and the receiver
        // is the call's receiver.  Its verdict has to be the same.
        out.add(cell("c761-r347-member-call-r88a1-lowering", "CWE-761",
                FreeNonHeapChecker.class,
                unit("r347bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r347good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                "action",
                unit("r347bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_GOOD,
                     "r347good.cpp", DECL + CLASSES + GOOD_OVERRIDE + CALLER_GOOD),
                1, 0, true));

        // The caller in a translation unit of its own: the dispatch has
        // to cross the file boundary.
        out.add(cell("c761-r347-member-call-cross-file", "CWE-761",
                FreeNonHeapChecker.class,
                unit("r347bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r347good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r347caller.cpp", DECL + CLASSES + CALLER_BAD),
                "action",
                unit("r347bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r347good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r347caller.cpp", DECL + CLASSES + CALLER_GOOD),
                1, 0, false));

        // The allocation kind of the argument has to cross the
        // member call: the method cannot know that the block it
        // deletes came from malloc unless the call site says so.
        // The quiet twin hands the method the MATCHING kind, so
        // the pairing is right and nothing is reported.
        out.add(cell("c762-r347-member-call-kind-crosses", "CWE-762",
                FreeNonHeapChecker.class,
                unit("r347bad.cpp", DECL + CLASSES + DELETE_ARRAY_OVERRIDE
                             + CALLER_MALLOC_DELETE),
                "action",
                unit("r347bad.cpp", DECL + CLASSES + DELETE_ARRAY_OVERRIDE
                             + CALLER_NEW_ARRAY_DELETE),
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
