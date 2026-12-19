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
package org.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import org.fathom.dfa.analyze.Checker;
import org.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R327: the capability matrix, fourteenth edition - the call that
 * DEREFERENCES its argument.
 *
 * <p>A call that takes a pointer and reads or writes through it has no
 * dereference instruction in the IR - the pointer is handed over by
 * value.  So the null pointer that goes into such a call was invisible
 * to a checker that only looks at loads, stores and field reads, and
 * the Juliet CWE-690 family ("NULL deref from return") - which is made
 * of exactly that shape - produced no finding at all.</p>
 *
 * <p>The catalogue of the calls that dereference their arguments is
 * {@code org.fathom.dfa.analyze.DerefArguments}; the family name
 * carries the argument position, so the question is asked per
 * position.</p>
 *
 * <p>Seven cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r327-call-strcpy} - the destination of a copy;</li>
 *   <li>{@code c476-r327-call-memcpy-dst} - the destination of a
 *       memory copy;</li>
 *   <li>{@code c476-r327-call-memcpy-src} - the SOURCE of a memory
 *       copy, which is the other position;</li>
 *   <li>{@code c476-r327-call-strlen} - a call that only READS its
 *       argument;</li>
 *   <li>{@code c476-r327-call-free} - the control: a call that does NOT
 *       dereference its argument must stay silent;</li>
 *   <li>{@code c476-r327-call-const-null} - a debt: the null pointer is
 *       the CONSTANT itself, not a variable;</li>
 *   <li>{@code c476-r327-user-fn-double} - a debt: one defect, two
 *       reports (the caller and the callee), and the caller's guard
 *       does not reach the callee's parameter.</li>
 * </ul>
 */
public final class R327MatrixCases {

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

    private R327MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void exit(int code);\n"
          + "extern void free(void *p);\n"
          + "extern char *strcpy(char *d, const char *s);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern unsigned long strlen(const char *s);\n";

    /** A user function that dereferences its parameter. */
    private static final String USER_FN =
            "void r327_use(char *q) {\n"
          + "  *q = 'x';\n"
          + "}\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The destination of a copy: the allocation is not checked and
        // the pointer goes into strcpy.
        out.add(cell("c476-r327-call-strcpy", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  strcpy(p, \"x\");\n"
                + "}\n"),
                "r327_s",
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  strcpy(p, \"x\");\n"
                + "}\n"),
                1, 0, null, null));

        // The destination of a memory copy.
        out.add(cell("c476-r327-call-memcpy-dst", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  memcpy(p, \"abc\", 3);\n"
                + "}\n"),
                "r327_s",
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  memcpy(p, \"abc\", 3);\n"
                + "}\n"),
                1, 0, null, null));

        // The SOURCE of a memory copy - the other position of the same
        // call.
        out.add(cell("c476-r327-call-memcpy-src", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  char buf[8];\n"
                + "  memcpy(buf, p, 3);\n"
                + "}\n"),
                "r327_s",
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  char buf[8];\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  memcpy(buf, p, 3);\n"
                + "}\n"),
                1, 0, null, null));

        // A call that only READS its argument.
        out.add(cell("c476-r327-call-strlen", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (strlen(p) > 0) { }\n"
                + "}\n"),
                "r327_s",
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  if (strlen(p) > 0) { }\n"
                + "}\n"),
                1, 0, null, null));

        // The control: a call that does NOT dereference its argument.
        // Handing a null to free is legal, so reporting it would be a
        // false positive - and the catalogue must not be "every call".
        out.add(cell("c476-r327-call-free", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  strcpy(p, \"x\");\n"
                + "}\n"),
                "r327_s",
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  free(p);\n"
                + "}\n"),
                1, 0, null, null));

        // A debt: the null pointer is the CONSTANT.  The call site's
        // argument is a variable, so the constant never reaches the
        // check - and the defect is missed.
        out.add(cell("c476-r327-call-const-null", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  strcpy(NULL, \"x\");\n"
                + "}\n"),
                null,
                unit("a.c",
                DECL
                + "void r327_s(void) {\n"
                + "  char buf[8];\n"
                + "  strcpy(buf, \"x\");\n"
                + "}\n"),
                0, 0, null, null));

        // A debt: one defect, two reports.  The caller hands over a
        // null pointer and the call site reports it - and the callee
        // reports its own dereference of the same pointer.  The
        // guarded variant shows the other half: the caller's guard
        // silences the call site but does NOT reach the callee's
        // parameter, so the callee still reports.
        out.add(cell("c476-r327-user-fn-double", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + USER_FN
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  r327_use(p);\n"
                + "}\n"),
                null,
                unit("a.c",
                DECL
                + USER_FN
                + "void r327_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  r327_use(p);\n"
                + "}\n"),
                2, 1,
                MiniCase.Verdict.KNOWN_FALSE_POSITIVE,
                MiniCase.Verdict.KNOWN_FALSE_POSITIVE));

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
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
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
