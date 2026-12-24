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
 * R398: the capability matrix, eighty-fourth edition - the override a
 * member call reaches.
 *
 * <p>A member call names the METHOD, not the class: every override of a
 * method shares the name.  So a summary that is keyed by the name is
 * the summary of whichever definition the map happened to keep, and
 * the call site reads it for every caller - including the callers
 * whose receiver is the OTHER class.</p>
 *
 * <p>The Juliet CWE-690 flow 81/82 families are that shape:</p>
 *
 * <pre>
 *   void bad() {
 *       char *data = (char *)calloc(20, sizeof(char));
 *       const ..._base &baseObject = ..._bad();
 *       baseObject.action(data);          // the BAD override
 *   }
 *   void goodB2G() {
 *       char *data = (char *)calloc(20, sizeof(char));
 *       const ..._base &baseObject = ..._goodB2G();
 *       baseObject.action(data);          // the GOOD override, which CHECKS
 *   }
 * </pre>
 *
 * <p>Both overrides are called {@code action}.  The good one checks the
 * pointer before it uses it, the bad one does not - and the summary
 * that was keyed by the name said "action dereferences its first
 * parameter", so the good caller was judged by the bad override.</p>
 *
 * <p>The fix asks the receiver's class which override runs, and reads
 * THAT override's own summary.  When the receiver's class is unknown -
 * it came in as a parameter - the call may reach every override, and
 * the analysis must not narrow it: the third cell pins that.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r398-override-dispatch} - the caller reaches the bad
 *       override.  Its quiet half is the TWIN: the same code with the
 *       caller reaching the good override.</li>
 *   <li>{@code c476-r398-override-dispatch-same-file} - the same, with the
 *       caller next to the override it reaches.</li>
 *   <li>{@code c476-r398-override-unknown-receiver} - the receiver comes
 *       in as a parameter, so its class is unknown and the call may
 *       reach every override.  It still reports; its quiet half is the
 *       TWIN whose overrides both check the pointer.</li>
 * </ul>
 */
public final class R398MatrixCases {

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

    private R398MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *calloc(unsigned long n, unsigned long size);\n"
            + "extern int strcpy(char *dst, const char *src);\n";

    /** The base class and the two classes that derive from it. */
    private static final String CLASSES =
            "class r398_base {\n"
            + "public:\n"
            + "  virtual void action(char *data) const = 0;\n"
            + "};\n"
            + "class r398_bad : public r398_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n"
            + "class r398_good : public r398_base {\n"
            + "public:\n"
            + "  void action(char *data) const;\n"
            + "};\n";

    /** The bad override: it uses the pointer without checking it. */
    private static final String BAD_OVERRIDE =
            "void r398_bad::action(char *data) const {\n"
            + "  strcpy(data, \"x\");\n"
            + "}\n";

    /** The good override: it checks the pointer before it uses it. */
    private static final String GOOD_OVERRIDE =
            "void r398_good::action(char *data) const {\n"
            + "  if (data != 0) {\n"
            + "    strcpy(data, \"x\");\n"
            + "  }\n"
            + "}\n";

    /** The caller of the bad override. */
    private static final String CALLER_BAD =
            "void r398_path() {\n"
            + "  char *data = (char *)calloc(20, 1);\n"
            + "  const r398_base &object = r398_bad();\n"
            + "  object.action(data);\n"
            + "}\n";

    /** The caller of the good override. */
    private static final String CALLER_GOOD =
            "void r398_path() {\n"
            + "  char *data = (char *)calloc(20, 1);\n"
            + "  const r398_base &object = r398_good();\n"
            + "  object.action(data);\n"
            + "}\n";

    /**
     * The caller whose receiver comes in as a parameter: the class of the
     * object is unknown, so the call may reach every override.
     */
    private static final String CALLER_UNKNOWN =
            "void r398_path(r398_base &object) {\n"
            + "  char *data = (char *)calloc(20, 1);\n"
            + "  object.action(data);\n"
            + "}\n";

    /**
     * The cells of the round.
     *
     * <p>The two overrides have to live in FILES OF THEIR OWN: the IR
     * keys a function by its leaf name, so two methods called
     * {@code action} in ONE translation unit are one function - and the
     * dispatch cannot tell them apart.</p>
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape the round is about: the caller reaches the bad
        // override.  The quiet half is the TWIN: the same code with the
        // caller reaching the good override, whose method checks.
        // The caller has a translation unit of its own - the shape the
        // corpus has.
        out.add(cell("c476-r398-override-dispatch", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("r398bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r398good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r398caller.cpp", DECL + CLASSES + CALLER_BAD),
                "r398_path",
                unit("r398bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r398good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r398caller.cpp", DECL + CLASSES + CALLER_GOOD),
                1, 0, true));

        // ── the same, with the caller next to the override it reaches.
        out.add(cell("c476-r398-override-dispatch-same-file", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("r398bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_BAD,
                     "r398good.cpp", DECL + CLASSES + GOOD_OVERRIDE),
                "r398_path",
                unit("r398bad.cpp", DECL + CLASSES + BAD_OVERRIDE + CALLER_GOOD,
                     "r398good.cpp", DECL + CLASSES + GOOD_OVERRIDE),
                1, 0, true));

        // ── the receiver's class is unknown: the call may reach EVERY
        // override, so the analysis must not narrow it.  The quiet half
        // is the TWIN whose overrides both check the pointer.
        out.add(cell("c476-r398-override-unknown-receiver", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("r398bad.cpp", DECL + CLASSES + BAD_OVERRIDE,
                     "r398good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r398caller.cpp", DECL + CLASSES + CALLER_UNKNOWN),
                "r398_path",
                unit("r398good.cpp", DECL + CLASSES + GOOD_OVERRIDE,
                     "r398caller.cpp", DECL + CLASSES + CALLER_UNKNOWN),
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
