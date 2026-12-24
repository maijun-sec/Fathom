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
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;

/**
 * R333: the capability matrix, twentieth edition - the place of the read.
 *
 * <p>An element read lowers to a step plus a load:</p>
 *
 * <pre>
 *   gep_0 = gep data_0, 0
 *   load_0 = *(gep_0)
 * </pre>
 *
 * <p>The load's address is the step's RESULT, but the pointer the
 * program checked is the step's BASE - so the null question has to be
 * asked of the base.  The element of an OBJECT goes the other way: its
 * address is inside the object, so it cannot be null at all.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r333-guarded-element} - the guard on the base covers
 *       the element read;</li>
 *   <li>{@code c476-r333-guarded-offset} - the same for the pointer
 *       arithmetic form ({@code *(data + 1)}), which lowers to a
 *       {@code BinaryOp} instead of a {@code GetElementPtr};</li>
 *   <li>{@code c476-r333-element-of-object} - the element of an object
 *       is never a null dereference;</li>
 *   <li>{@code c476-r333-null-side-element} - the fix must not lose the
 *       read that happens on the NULL side of the check.</li>
 * </ul>
 *
 * <p>The counts of the element cells are TWO: the checker reports the
 * step and the load of the same place.  That is one defect reported at
 * two instructions, and it is pinned here on purpose - the counts are
 * what the checker does today.</p>
 */
public final class R333MatrixCases {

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

    private R333MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void exit(int code);\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The guard is on the base, the read is one step down.  The
        // quiet half is the same program with the check.
        out.add(cell("c476-r333-guarded-element", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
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
                2, 0, null, null));

        // The same read in the pointer arithmetic form: it lowers to a
        // BinaryOp instead of a GetElementPtr, so the reader has to
        // know both shapes.
        out.add(cell("c476-r333-guarded-offset", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(4);\n"
                + "  char c = *(data + 1);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(4);\n"
                + "  if (data != NULL) {\n"
                + "    char c = *(data + 1);\n"
                + "  }\n"
                + "}\n"),
                1, 0, null, null));

        // The base of an element read is sometimes an OBJECT and not a
        // pointer: the address of an element of an object is inside the
        // object, so it cannot be null.
        out.add(cell("c476-r333-element-of-object", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = NULL;\n"
                + "  data[0] = 1;\n"
                + "}\n"),
                "f",
                unit("a.c",
                "void f(void) {\n"
                + "  char arr[4];\n"
                + "  arr[0] = 1;\n"
                + "}\n"),
                1, 0, null, null));

        // The fix must not lose the read that happens on the NULL side
        // of the check.
        out.add(cell("c476-r333-null-side-element", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(4);\n"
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
                + "  char *data = (char *)malloc(4);\n"
                + "  if (data != NULL) {\n"
                + "    char c = data[0];\n"
                + "  }\n"
                + "}\n"),
                2, 0, null, null));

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
