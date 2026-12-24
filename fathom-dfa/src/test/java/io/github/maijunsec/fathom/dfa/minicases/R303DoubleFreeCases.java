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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.minicases;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;

/**
 * R303: the double free cell of the points-to column.
 *
 * <p>R302 pinned two of these cells as <em>known gaps</em>: the engine
 * was silent on a buffer that was freed through a copy of the pointer,
 * and on the same buffer freed once by a helper and once by the
 * caller.  The reason was not that the rule was hard - it was that
 * the checker compared free sites by the <em>name</em> of the
 * variable, and a name is not an object:</p>
 *
 * <ul>
 *   <li>a <b>copy</b> - {@code char *q = p;} - one object, two
 *       names;</li>
 *   <li>a <b>call</b> - the helper frees the caller's pointer, and the
 *       caller frees it too - one object, two names, and the two
 *       names are in two different functions;</li>
 *   <li>a <b>file</b> - the helper that frees lives in another
 *       translation unit;</li>
 *   <li>a <b>caller</b> - two callers of one helper, one of them
 *       releases the same object twice and the other releases two
 *       different objects; the finding has to land on the first one
 *       only.</li>
 * </ul>
 *
 * <p>Three cells pin the boundaries, and they are as important as the
 * reporting ones: two different allocations under two names are two
 * objects, the same name with a reallocation in between is a new
 * object, and the same name with the same object is the case the rule
 * has always caught - so the new comparison must not lose it.</p>
 *
 * <p>The last two cells' reporting shape expects <em>zero</em>
 * findings: the shape is the one the rule must not fire on, and the
 * expectation says so.</p>
 */
public final class R303DoubleFreeCases {

    /**
     * The shape of one cell: the reporting snippet and the quiet one.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that judges the snippet
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction a function a finding has to sit on, or null
     * @param reportVerdict  how the reporting shape relates to the rule
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, int reportCount, String reportFunction,
                        MiniCase.Verdict reportVerdict,
                        String[] quietFiles, int quietCount) { }

    private R303DoubleFreeCases() { }

    /** The cells of the column. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The same object under two names in one function.
        out.add(cell("c415-r303-copy", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = p;\n"
                + "  free(q);\n"
                + "  free(p);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "}\n"),
                0));

        // The same, the other way round: the order of the two frees
        // does not decide whether they are the same object.
        out.add(cell("c415-r303-copy-reversed", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = p;\n"
                + "  free(p);\n"
                + "  free(q);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "}\n"),
                0));

        // The helper frees the copy, the caller frees the original: the
        // two names are in two different functions.
        out.add(cell("c415-r303-cross-proc", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_release(void *p) { free(p); }\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = p;\n"
                + "  r303_release(q);\n"
                + "  r303_release(p);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_release(void *p) { free(p); }\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r303_release(p);\n"
                + "}\n"),
                0));

        // The helper that frees lives in another translation unit.
        out.add(cell("c415-r303-cross-file", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r303_release(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = p;\n"
                + "  r303_release(q);\n"
                + "  r303_release(p);\n"
                + "}\n",
                "b.c",
                "extern void free(void *p);\n"
                + "void r303_release(void *p) { free(p); }\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void r303_release(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  r303_release(p);\n"
                + "}\n",
                "b.c",
                "extern void free(void *p);\n"
                + "void r303_release(void *p) { free(p); }\n"),
                0));

        // Two callers of one helper. The bad one releases the same
        // object twice; the good one releases two different objects.
        // The finding has to land on the bad one only.
        out.add(cell("c415-r303-domain", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_release(void *p) { free(p); }\n"
                + "void r303_bad(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = p;\n"
                + "  r303_release(q);\n"
                + "  r303_release(p);\n"
                + "}\n"
                + "void r303_good(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = (char *)malloc(10);\n"
                + "  r303_release(q);\n"
                + "  r303_release(p);\n"
                + "}\n"),
                1, "r303_bad", MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_release(void *p) { free(p); }\n"
                + "void r303_good(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = (char *)malloc(10);\n"
                + "  r303_release(q);\n"
                + "  r303_release(p);\n"
                + "}\n"),
                0));

        // The case the rule has always caught: one name, one object,
        // released twice. The new comparison is about the object, so
        // it must not lose this.
        out.add(cell("c415-r303-same-name", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "  free(p);\n"
                + "}\n"),
                1, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "}\n"),
                0));

        // Two different allocations under two names are two objects:
        // the rule must not fire.
        out.add(cell("c415-r303-two-objects", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  char *q = (char *)malloc(10);\n"
                + "  free(q);\n"
                + "  free(p);\n"
                + "}\n"),
                0, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "}\n"),
                0));

        // The same name with a reallocation in between is a new object:
        // the rule must not fire.
        out.add(cell("c415-r303-realloc", "CWE-415", DoubleFreeChecker.class,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "  p = (char *)malloc(20);\n"
                + "  free(p);\n"
                + "}\n"),
                0, null, MiniCase.Verdict.AS_EXPECTED,
                unit("a.c",
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void r303_f(void) {\n"
                + "  char *p = (char *)malloc(10);\n"
                + "  free(p);\n"
                + "}\n"),
                0));

        return out;
    }

    /** The cases of the column. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .verdict(c.reportVerdict());
            if (c.reportFunction() != null) report.function(c.reportFunction());
            for (String[] f : filesOf(c.reportFiles())) report.file(f[0], f[1]);
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            for (String[] f : filesOf(c.quietFiles())) quiet.file(f[0], f[1]);
            out.add(quiet.build());
        }
        return out;
    }

    /** One cell of the column. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                              String[] reportFiles, int reportCount, String reportFunction,
                              MiniCase.Verdict reportVerdict,
                              String[] quietFiles, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportCount, reportFunction,
                reportVerdict, quietFiles, quietCount);
    }

    /**
     * The files of a case: the name and the source of each, in pairs.
     *
     * <p>The flat shape keeps the call sites readable - a case with two
     * translation units is one call with four arguments, not two calls
     * with a helper in between.</p>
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
