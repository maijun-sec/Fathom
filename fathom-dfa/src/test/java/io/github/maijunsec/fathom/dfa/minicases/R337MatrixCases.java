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
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;

/**
 * R337: the capability matrix, twenty-fourth edition - the strcpy that
 * does not fit the destination.
 *
 * <p>The strcpy shape asked "is the destination a variable and the
 * source not a literal?".  That question says nothing about SIZE: a
 * heap buffer of fifty bytes and a heap buffer of a hundred bytes
 * both answered yes, so the good side of the Juliet CWE-122 families
 * was reported too.</p>
 *
 * <p>The copy writes {@code strlen(src) + 1} bytes, so the question
 * needs two numbers:</p>
 *
 * <ul>
 *   <li>the LENGTH of the string in the source - the bound a memset
 *       gives ({@code memset(p, 'A', 99)} means the string in there is
 *       at most ninety-nine characters);</li>
 *   <li>the CAPACITY of the destination - the reader R336 added.</li>
 * </ul>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c122-r337-strcpy-longer-heap} - the destination is a
 *       heap buffer;</li>
 *   <li>{@code c121-r337-strcpy-longer-local} - the destination is a
 *       local array;</li>
 *   <li>{@code c122-r337-strcpy-longer-heap-source} - the SOURCE is a
 *       heap buffer (the Juliet {@code c_src_char_cpy} shape: the two
 *       sides differ in the length of the string, not in the size of
 *       the buffer);</li>
 *   <li>{@code c121-r337-strcpy-longer-field} - the destination is a
 *       field of a struct.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, and only the size changed - the destination's capacity, or
 * the length of the string.</p>
 */
public final class R337MatrixCases {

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

    private R337MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern char *strcpy(char *d, const char *s);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void *malloc(unsigned long n);\n";

    /** A source whose string is ninety-nine characters long. */
    private static final String SOURCE_99 =
            "  char source[100];\n"
          + "  memset(source, 'C', 99);\n"
          + "  source[99] = '\\0';\n";

    /** The same source, in a heap buffer. */
    private static final String HEAP_SOURCE_99 =
            "  char *source = (char *)malloc(100);\n"
          + "  memset(source, 'C', 99);\n"
          + "  source[99] = '\\0';\n";

    /** The same source, forty-nine characters long. */
    private static final String HEAP_SOURCE_49 =
            "  char *source = (char *)malloc(100);\n"
          + "  memset(source, 'C', 49);\n"
          + "  source[49] = '\\0';\n";

    /** The struct the field shape uses. */
    private static final String HOLDER =
            "typedef struct { char first[50]; void *second; } holder;\n";

    /** The struct the quiet field shape uses. */
    private static final String WIDE_HOLDER =
            "typedef struct { char first[100]; void *second; } holder;\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The destination is a heap buffer.
        out.add(cell("c122-r337-strcpy-longer-heap", "CWE-122",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(50);\n"
                + SOURCE_99
                + "  strcpy(data, source);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(100);\n"
                + SOURCE_99
                + "  strcpy(data, source);\n"
                + "}\n"),
                1, 0, null, null));

        // The destination is a local array.
        out.add(cell("c121-r337-strcpy-longer-local", "CWE-121",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char dest[50] = \"\";\n"
                + SOURCE_99
                + "  strcpy(dest, source);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char dest[100] = \"\";\n"
                + SOURCE_99
                + "  strcpy(dest, source);\n"
                + "}\n"),
                1, 0, null, null));

        // The SOURCE is a heap buffer: the two sides differ in the
        // length of the string, not in the size of the buffer.
        out.add(cell("c122-r337-strcpy-longer-heap-source", "CWE-122",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char dest[50] = \"\";\n"
                + HEAP_SOURCE_99
                + "  strcpy(dest, source);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char dest[50] = \"\";\n"
                + HEAP_SOURCE_49
                + "  strcpy(dest, source);\n"
                + "}\n"),
                1, 0, null, null));

        // The destination is a field of a struct.
        out.add(cell("c121-r337-strcpy-longer-field", "CWE-121",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                HOLDER
                + DECL
                + "void f(void) {\n"
                + "  holder s;\n"
                + SOURCE_99
                + "  strcpy(s.first, source);\n"
                + "}\n"),
                "f",
                unit("a.c",
                WIDE_HOLDER
                + DECL
                + "void f(void) {\n"
                + "  holder s;\n"
                + SOURCE_99
                + "  strcpy(s.first, source);\n"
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
