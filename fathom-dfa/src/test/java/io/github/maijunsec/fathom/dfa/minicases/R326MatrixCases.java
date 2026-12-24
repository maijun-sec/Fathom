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
 * R326: the capability matrix, thirteenth edition - the null CHECK.
 *
 * <p>The twelfth edition ended with two debts, both about taint.  This
 * edition asks about the other half of the null story: a program that
 * <em>checks</em> a pointer before it dereferences it.</p>
 *
 * <p>C spells the null pointer in three ways, and the TAC records all
 * three differently - so the check was invisible when it was spelled the
 * way C spells it, and a program that HAS the check was reported:</p>
 *
 * <ul>
 *   <li>{@code p == 0} - the operand is a constant;</li>
 *   <li>{@code p == NULL} - the operand is a <em>variable</em>, because
 *       {@code NULL} expands to a cast of zero;</li>
 *   <li>{@code p == null} - an identifier nobody defines.</li>
 * </ul>
 *
 * <p>Six cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r326-guard-null} - the guard spelled {@code NULL};</li>
 *   <li>{@code c476-r326-guard-zero} - the same guard spelled {@code 0},
 *       the control that pins the spelling that already worked;</li>
 *   <li>{@code c476-r326-guard-and} - the logical AND short-circuits and
 *       the bitwise AND does not;</li>
 *   <li>{@code c476-r326-rebind} - the check proves one value not null,
 *       and a later assignment gives the same NAME a new value;</li>
 *   <li>{@code c476-r326-guard-copy} - the check is on one name and the
 *       dereference is on a copy of it;</li>
 *   <li>{@code c476-r326-call-arg} - a debt: the null pointer goes into
 *       a CALL that dereferences it, and the engine does not see it.</li>
 * </ul>
 */
public final class R326MatrixCases {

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

    private R326MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void *realloc(void *p, unsigned long n);\n"
          + "extern void exit(int code);\n"
          + "extern char *strcpy(char *d, const char *s);\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The check spelled NULL.  The reporting half has no check at
        // all; the quiet half checks the pointer the way C spells the
        // check, and the program is correct.
        out.add(cell("c476-r326-guard-null", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  *p = 'x';\n"
                + "}\n"),
                "r326_s",
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  *p = 'x';\n"
                + "}\n"),
                1, 0, null, null));

        // The same check spelled 0 - the control that pins the
        // spelling that always worked.
        out.add(cell("c476-r326-guard-zero", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  *p = 'x';\n"
                + "}\n"),
                "r326_s",
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == 0) { exit(-1); }\n"
                + "  *p = 'x';\n"
                + "}\n"),
                1, 0, null, null));

        // The logical AND short-circuits: the member read does not
        // happen when the pointer is null.  The bitwise AND evaluates
        // both sides, and that is the defect.
        out.add(cell("c476-r326-guard-and", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "struct r326_s { int a; };\n"
                + "void r326_s(void) {\n"
                + "  struct r326_s *p = NULL;\n"
                + "  if ((p != NULL) & (p->a == 5)) { }\n"
                + "}\n"),
                null,
                unit("a.c",
                "struct r326_s { int a; };\n"
                + "void r326_s(void) {\n"
                + "  struct r326_s *p = NULL;\n"
                + "  if ((p != NULL) && (p->a == 5)) { }\n"
                + "}\n"),
                1, 0, null, null));

        // The check proves ONE value not null, and the program then
        // gives the same name a new value - which may be null again.
        out.add(cell("c476-r326-rebind", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  p = (char *)realloc(p, 40);\n"
                + "  *p = 'x';\n"
                + "}\n"),
                "r326_s",
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  *p = 'x';\n"
                + "}\n"),
                1, 0, null, null));

        // The check is on one name and the dereference is on a copy of
        // it - the copy equivalence has to carry the check over.
        out.add(cell("c476-r326-guard-copy", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  char *q = p;\n"
                + "  *q = 'x';\n"
                + "}\n"),
                "r326_s",
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  char *q = p;\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  *q = 'x';\n"
                + "}\n"),
                1, 0, null, null));

        // A debt: the null pointer goes into a CALL that dereferences
        // it.  The engine sees the pointer use and the call, but not
        // that the call dereferences its argument - so the defect is
        // missed.  This is the shape the Juliet CWE-690 family is
        // made of.
        out.add(cell("c476-r326-call-arg", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  strcpy(p, \"Initialize\");\n"
                + "}\n"),
                null,
                unit("a.c",
                DECL
                + "void r326_s(void) {\n"
                + "  char *p = (char *)malloc(20);\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  strcpy(p, \"Initialize\");\n"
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
