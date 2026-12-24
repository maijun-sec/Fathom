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
 * R334: the capability matrix, twenty-first edition - the wide checker's
 * base.
 *
 * <p>The wide CWE-476 checker builds a SAFE set per block, and it IS
 * direction sensitive - but the safe set is keyed by the name of the
 * variable the check compared, and the read's address is the step's
 * RESULT:</p>
 *
 * <pre>
 *   if (data != NULL) { char c = data[0]; }
 *
 *   gep_0 = gep data_0, 0
 *   load_0 = *(gep_0)
 * </pre>
 *
 * <p>The program checked {@code data}; the engine asked about
 * {@code gep_0}.  So the wide checker reported a read the program
 * guards - and the narrow checker did not, because R333 taught it to
 * ask of the pointer the read goes THROUGH.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r334-wide-guarded-element} - the check on the base
 *       covers the element read;</li>
 *   <li>{@code c476-r334-wide-guarded-malloc} - the same for the
 *       allocation shape, which is the Juliet {@code null_check_after_deref}
 *       family;</li>
 *   <li>{@code c476-r334-wide-null-side-element} - the fix must not lose
 *       the read that happens on the NULL side of the check;</li>
 *   <li>{@code c476-r334-wide-arithmetic} - the WIDE checker does not
 *       see the pointer arithmetic form at all, and that silence is
 *       written down as a gap.</li>
 * </ul>
 *
 * <p>The counts of the wide cells are ONE: the wide checker reports the
 * dereference once, on the load.</p>
 */
public final class R334MatrixCases {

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

    private R334MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void exit(int code);\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The guard is on the base, the read is one step down.  The
        // quiet half is the same program with the check.
        out.add(cell("c476-r334-wide-guarded-element", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = NULL;\n"
                + "  char c = data[0];\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = NULL;\n"
                + "  if (data != NULL) {\n"
                + "    char c = data[0];\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // The allocation shape: an allocator may return null, so the
        // result has to be checked before the first dereference.  This
        // is the Juliet null_check_after_deref family.
        out.add(cell("c476-r334-wide-guarded-malloc", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(4);\n"
                + "  char c = data[0];\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(4);\n"
                + "  if (data != NULL) {\n"
                + "    char c = data[0];\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // The fix must not lose the read that happens on the NULL side
        // of the check.
        out.add(cell("c476-r334-wide-null-side-element", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = NULL;\n"
                + "  if (data != NULL) {\n"
                + "    char c = data[0];\n"
                + "  } else {\n"
                + "    char d = data[1];\n"
                + "  }\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = NULL;\n"
                + "  if (data != NULL) {\n"
                + "    char c = data[0];\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // The pointer arithmetic form: `*(data + 1)` lowers to a
        // BinaryOp instead of a GetElementPtr.  R334 wrote this cell
        // down as a GAP - the wide checker did not recognise the shape
        // as a use of the pointer at all.  R335 pays it: the checker
        // resolves the base of the address for both shapes, so the
        // silence is gone and the cell is green.
        out.add(cell("c476-r334-wide-arithmetic", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = NULL;\n"
                + "  char c = *(data + 1);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = NULL;\n"
                + "  if (data != NULL) {\n"
                + "    char c = *(data + 1);\n"
                + "  }\n"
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
