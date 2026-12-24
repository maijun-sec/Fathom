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
 * R328: the capability matrix, fifteenth edition - the null pointer
 * that CROSSES a call boundary.
 *
 * <p>Two sides look at one defect: the CALL SITE asks "is the argument
 * null here?", the CALLEE asks "is my parameter null?".  Each side
 * knows half of the story, and a defect neither side can see alone is
 * a defect nobody reports.</p>
 *
 * <p>Four things were wrong at the boundary:</p>
 *
 * <ul>
 *   <li>the argument that IS the null (a literal, or a cast of zero)
 *       was invisible at the call site - the caller-side summary read
 *       it, the call site did not;</li>
 *   <li>the callee's own guard did not silence the call site;</li>
 *   <li>the caller's guard did not reach the callee's parameter;</li>
 *   <li>one defect was reported twice - once at the call site, once
 *       inside the callee.</li>
 * </ul>
 *
 * <p>Six cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r328-const-null} - the argument is the null
 *       literal;</li>
 *   <li>{@code c476-r328-const-null-cast} - the argument is a cast of
 *       zero;</li>
 *   <li>{@code c476-r328-user-fn-null} - the caller's guard, and the
 *       one report a defect gets;</li>
 *   <li>{@code c476-r328-callee-guard} - the callee's own guard, and
 *       the twin that writes BEFORE it checks;</li>
 *   <li>{@code c476-r328-two-callers} - two callers of one helper, one
 *       of them handing over a null;</li>
 *   <li>{@code c690-r328-null-return} - the null comes out of a
 *       function.</li>
 * </ul>
 */
public final class R328MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on, or
     *                       null when the function does not matter
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     * @param reportVerdict  the verdict of the reporting shape, or null
     *                       to derive it from the count
     * @param quietVerdict   the verdict of the quiet shape, or null to
     *                       derive it from the count
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount,
                        MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) { }

    private R328MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void exit(int code);\n"
          + "extern void free(void *p);\n"
          + "extern char *strcpy(char *d, const char *s);\n";

    /** A user function that writes through its parameter. */
    private static final String USER_FN =
            "void use(char *q) {\n"
          + "  *q = 'x';\n"
          + "}\n";

    /** The same, but it checks its parameter FIRST. */
    private static final String USER_FN_GUARDED =
            "void use(char *q) {\n"
          + "  if (q == NULL) { return; }\n"
          + "  *q = 'x';\n"
          + "}\n";

    /** The same, but it writes through the parameter BEFORE the check. */
    private static final String USER_FN_LATE_GUARD =
            "void use(char *q) {\n"
          + "  *q = 'x';\n"
          + "  if (q == NULL) { return; }\n"
          + "}\n";

    /** A function that hands back a null pointer. */
    private static final String NULL_RETURNER =
            "char *get_null(void) {\n"
          + "  return NULL;\n"
          + "}\n";

    /** A function that hands back a good pointer. */
    private static final String OK_RETURNER =
            "char *get_ok(void) {\n"
          + "  static char buf[8];\n"
          + "  return buf;\n"
          + "}\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The argument IS the null - the literal.  The front end keeps
        // it as a variable (a cast of zero), so the call site has to
        // read the VALUE, not only the name.
        out.add(cell("c476-r328-const-null", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  strcpy(NULL, \"x\");\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char buf[8];\n"
                + "  strcpy(buf, \"x\");\n"
                + "}\n"),
                1, 0, null, null));

        // The same, spelled as a cast of zero.
        out.add(cell("c476-r328-const-null-cast", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  strcpy((char *)0, \"x\");\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char buf[8];\n"
                + "  strcpy(buf, \"x\");\n"
                + "}\n"),
                1, 0, null, null));

        // The caller's guard - and the one report a defect gets.  The
        // report half pins the function the finding has to sit on: the
        // CALLER owns the defect, not the callee.
        out.add(cell("c476-r328-user-fn-null", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + USER_FN
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  use(p);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + USER_FN
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  use(p);\n"
                + "}\n"),
                1, 0, null, null));

        // The callee's own guard.  The twin that writes BEFORE it
        // checks is the defective one - the check does not cover the
        // dereference, so the call site still has to report.
        out.add(cell("c476-r328-callee-guard", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + USER_FN_LATE_GUARD
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  use(p);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + USER_FN_GUARDED
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  use(p);\n"
                + "}\n"),
                1, 0, null, null));

        // Two callers of one helper: one hands over a null, the other
        // does not.  Exactly one defect, so exactly one report.
        out.add(cell("c476-r328-two-callers", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + USER_FN
                + "void bad(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  use(p);\n"
                + "}\n"),
                "bad",
                unit("a.c",
                DECL
                + USER_FN
                + "void good(void) {\n"
                + "  char buf[8];\n"
                + "  use(buf);\n"
                + "}\n"),
                1, 0, null, null));

        // The null comes out of a function - the CWE-690 namesake.
        out.add(cell("c690-r328-null-return", "CWE-690",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + NULL_RETURNER
                + "void f(void) {\n"
                + "  strcpy(get_null(), \"x\");\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + OK_RETURNER
                + "void f(void) {\n"
                + "  strcpy(get_ok(), \"x\");\n"
                + "}\n"),
                1, 0, null, null));

        return out;
    }

    /**
     * The cells of the round, with the counts they have to have.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .verdict(c.reportVerdict() == null
                            ? derivedVerdict(c.reportCount(), true) : c.reportVerdict());
            if (c.reportFunction() != null) {
                report.function(c.reportFunction());
            }
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount())
                    .verdict(c.quietVerdict() == null
                            ? derivedVerdict(c.quietCount(), false) : c.quietVerdict());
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
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(0);
            for (String[] f : filesOf(c.quietFiles())) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * The verdict a count implies when the cell does not say.
     */
    private static MiniCase.Verdict derivedVerdict(int count, boolean reporting) {
        if (reporting) {
            return count == 0 ? MiniCase.Verdict.KNOWN_GAP : MiniCase.Verdict.AS_EXPECTED;
        }
        return count > 0 ? MiniCase.Verdict.KNOWN_FALSE_POSITIVE : MiniCase.Verdict.AS_EXPECTED;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String reportFunction, String[] quietFiles,
                             int reportCount, int quietCount,
                             MiniCase.Verdict reportVerdict, MiniCase.Verdict quietVerdict) {
        return new Cell(id, rule, checker, reportFiles, reportFunction, quietFiles,
                reportCount, quietCount, reportVerdict, quietVerdict);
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
