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
 * R323: the capability matrix, tenth edition - what a file-scope slot
 * holds.
 *
 * <p>The ninth edition ended with a debt: the content of a file-scope
 * slot was not in the place model, so the quiet half of the slot cell
 * still fired.  A file-scope variable is an <em>object</em> with static
 * storage duration, and its slot is a place like any other - so this
 * edition asks the question the debt was about.</p>
 *
 * <p>Three cells, and they are three levels of the same question:</p>
 *
 * <ul>
 *   <li>the slot holds the address of another file-scope variable, and
 *       that variable holds the null pointer - the reading is a null
 *       dereference; the twin holds a real pointer and the program is
 *       correct;</li>
 *   <li>the same, but the value of the variable behind the slot is
 *       decided by an assignment in <em>another unit</em> - the fact is
 *       about the program, not about the reading function;</li>
 *   <li>a chain of slots - the slot of the slot of the slot - where the
 *       reading walks two hops before it reaches the value.</li>
 * </ul>
 *
 * <p>The chain is the cell that needed the second half of the round.
 * The two values of one function can share a name - the compiler calls
 * both of them {@code deref} - and a null channel keyed by the name
 * cannot tell them apart, so the chain fired twice: once on the value
 * that is null and once on the value that is not.</p>
 */
public final class R323MatrixCases {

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

    private R323MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The slot holds the address of a file-scope variable, and that
        // variable holds the null pointer.  The twin holds a real one.
        out.add(cell("c476-r323-slot-content", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char **r323_g_pp;\n"
                + "void r323_s(void) {\n"
                + "  char c = **r323_g_pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r323_g_null;\n"
                + "char **r323_g_pp = &r323_g_null;\n"),
                "r323_s",
                unit("a.c",
                "extern char **r323_g_pp;\n"
                + "void r323_s(void) {\n"
                + "  char c = **r323_g_pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r323_g_real = \"abc\";\n"
                + "char **r323_g_pp = &r323_g_real;\n"),
                1, 0, null, null));

        // The same, but the value behind the slot is decided in ANOTHER
        // unit: the fact is about the program, not about the function
        // that reads it.
        out.add(cell("c476-r323-slot-cross-file", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char **r323_g_pp;\n"
                + "void r323_s(void) {\n"
                + "  char c = **r323_g_pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r323_g_null;\n"
                + "char **r323_g_pp = &r323_g_null;\n",
                "c.c",
                "extern char *r323_g_null;\n"
                + "void r323_clear(void) { r323_g_null = 0; }\n"),
                "r323_s",
                unit("a.c",
                "extern char **r323_g_pp;\n"
                + "void r323_s(void) {\n"
                + "  char c = **r323_g_pp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r323_g_real = \"abc\";\n"
                + "char **r323_g_pp = &r323_g_real;\n",
                "c.c",
                "extern char *r323_g_real;\n"
                + "void r323_set(void) { r323_g_real = \"xyz\"; }\n"),
                1, 0, null, null));

        // A CHAIN of slots: the reading walks two hops before it reaches
        // the value.  This is the cell that needed the null channel to
        // be exact about a value rather than about a name.
        out.add(cell("c476-r323-slot-chain", "CWE-476",
                NullPtrDereferenceChecker.class,
                unit("a.c",
                "extern char ***r323_g_ppp;\n"
                + "void r323_s(void) {\n"
                + "  char c = ***r323_g_ppp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r323_g_null;\n"
                + "char **r323_g_pp = &r323_g_null;\n"
                + "char ***r323_g_ppp = &r323_g_pp;\n"),
                "r323_s",
                unit("a.c",
                "extern char ***r323_g_ppp;\n"
                + "void r323_s(void) {\n"
                + "  char c = ***r323_g_ppp;\n"
                + "  if (c == 0) { c = 1; }\n"
                + "}\n",
                "b.c",
                "char *r323_g_real = \"abc\";\n"
                + "char **r323_g_pp = &r323_g_real;\n"
                + "char ***r323_g_ppp = &r323_g_pp;\n"),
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
