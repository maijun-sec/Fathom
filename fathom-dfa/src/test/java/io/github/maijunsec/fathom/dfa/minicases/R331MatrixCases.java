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
import io.github.maijunsec.fathom.dfa.checkers.memory.SizeofMismatchChecker;

/**
 * R331: the capability matrix, eighteenth edition - the copy shape.
 *
 * <p>R330 taught the rule to recognise "the size came from a
 * {@code sizeof} on a POINTER", and it fired on every such copy.  But
 * the same eight bytes are the right length for copying a POINTER and
 * eight bytes too many for copying the DATA behind one:</p>
 *
 * <pre>
 *   memcpy(dst, &amp;p, sizeof(p));    // a pointer is copied - eight bytes is right
 *   memcpy(buf, src, sizeof(src));    // the data is copied - eight bytes is too many
 * </pre>
 *
 * <p>The discriminator is the type of the COPIED operand: {@code &amp;p}
 * has type {@code char **} (its element is a pointer) and {@code src}
 * has type {@code char *} (its element is one byte).</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c467-r331-copy-pointer} - copying a pointer: the size
 *       is right, so the rule has to stay quiet;</li>
 *   <li>{@code c467-r331-copy-data} - copying the data behind a
 *       pointer: the size is too big;</li>
 *   <li>{@code c467-r331-copy-int-data} - the same with a four-byte
 *       element;</li>
 *   <li>{@code c467-r331-memset-data} - a {@code memset} into the data
 *       behind a pointer.</li>
 * </ul>
 */
public final class R331MatrixCases {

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

    private R331MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long n);\n"
          + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern void *memset(void *d, int c, unsigned long n);\n"
          + "extern void exit(int code);\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // Copying a POINTER: eight bytes is the size of the element,
        // so the size is right and the rule has to stay quiet.  The
        // reporting half is the same call with the DATA behind the
        // pointer, where eight bytes is eight too many.
        out.add(cell("c467-r331-copy-pointer", "CWE-467",
                SizeofMismatchChecker.class,
                unit("a.c",
                DECL
                + "void f(char *buf, char *src) {\n"
                + "  memcpy(buf, src, sizeof(src));\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(char *dst, char *p) {\n"
                + "  memcpy(dst, &p, sizeof(p));\n"
                + "}\n"),
                1, 0, null, null));

        // The same, with an element of four bytes: eight is still too
        // many, and the quiet half copies a pointer.
        out.add(cell("c467-r331-copy-int-data", "CWE-467",
                SizeofMismatchChecker.class,
                unit("a.c",
                DECL
                + "void f(char *buf, int *isrc) {\n"
                + "  memcpy(buf, isrc, sizeof(isrc));\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(char *dst, int *ip) {\n"
                + "  memcpy(dst, &ip, sizeof(ip));\n"
                + "}\n"),
                1, 0, null, null));

        // A memset writes into the destination - the element is the
        // destination's element, not the source's.
        out.add(cell("c467-r331-memset-data", "CWE-467",
                SizeofMismatchChecker.class,
                unit("a.c",
                DECL
                + "void f(char *p) {\n"
                + "  memset(p, 0, sizeof(p));\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(char **pp) {\n"
                + "  memset(pp, 0, sizeof(pp));\n"
                + "}\n"),
                1, 0, null, null));

        // The allocation family is unchanged by R331 - the room is for
        // the data behind the pointer, and the size constant carries
        // that size.  This cell pins it.
        out.add(cell("c467-r331-alloc-data", "CWE-467",
                SizeofMismatchChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(sizeof(p));\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  char c = *p;\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *p = (char *)malloc(sizeof(*p));\n"
                + "  if (p == NULL) { exit(-1); }\n"
                + "  char c = *p;\n"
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
