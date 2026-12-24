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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R321: the capability matrix, eighth edition - the constant values a
 * file-scope pointer can start out with, and the null that travels
 * through a call.
 *
 * <p>The seventh edition fixed the one initializer that is an address
 * written out ({@code &storage}).  This edition covers the two the
 * front end used to drop - the <b>decay</b> of an array
 * ({@code char *g = arr;}) and a <b>string literal</b>
 * ({@code char *g = "abc";}) - and the null that crosses a call as a
 * <b>literal</b> ({@code sink(0)}).</p>
 *
 * <p>All three were found by the round's shape probe, and all three
 * were wrong in the same way: a pointer that cannot be null was
 * reported as one that might be, or a null that was handed over was
 * not seen.</p>
 */
public final class R321MatrixCases {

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

    private R321MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The global is initialised with the DECAY of an array - the
        // address of the array, which is not null.  The twin is
        // initialised with null.
        out.add(cell("c476-r321-array-decay", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char *r321_g;\n"
                + "void r321_s(void) {\n"
                + "  char c = *r321_g;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char r321_arr[4];\n"
                + "char *r321_g = 0;\n"),
                "r321_s",
                unit("a.c",
                "extern char *r321_g;\n"
                + "void r321_s(void) {\n"
                + "  char c = *r321_g;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char r321_arr[4];\n"
                + "char *r321_g = r321_arr;\n"),
                1, 0, null, null));

        // The global is initialised with a string literal - the address
        // of the literal, which is not null.  The twin is initialised
        // with null.
        out.add(cell("c476-r321-string-literal", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char *r321_g;\n"
                + "void r321_s(void) {\n"
                + "  char c = *r321_g;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r321_g = 0;\n"),
                "r321_s",
                unit("a.c",
                "extern char *r321_g;\n"
                + "void r321_s(void) {\n"
                + "  char c = *r321_g;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r321_g = \"abc\";\n"),
                1, 0, null, null));

        // The caller hands a LITERAL null over to a callee that
        // derefs its parameter.  The twin hands over the address of a
        // local - a value that is not null.
        // R328: the landing moves from the callee to the CALLER.
        // The call site could not see a literal null argument at
        // all back then (that was the gap R327 closed), so the
        // report had to come from the callee.  The caller owns the
        // fact, so the report belongs there.
        out.add(cell("c476-r321-null-literal-argument", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "void r321_take(char *p) {\n"
                + "  char c = *p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"
                + "void r321_s(void) {\n"
                + "  r321_take(0);\n"
                + "}\n"),
                "r321_s",
                unit("a.c",
                "void r321_take(char *p) {\n"
                + "  char c = *p;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n"
                + "void r321_s(void) {\n"
                + "  char b;\n"
                + "  r321_take(&b);\n"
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
