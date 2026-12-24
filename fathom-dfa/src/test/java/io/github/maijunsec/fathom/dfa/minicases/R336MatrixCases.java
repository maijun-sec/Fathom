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
 * R336: the capability matrix, twenty-third edition - the copy that does
 * not fit the destination.
 *
 * <p>A buffer overflow is a comparison between two numbers: how much
 * the copy writes, and how much the destination can take.  The
 * checker had three shapes and none of them compared those two
 * numbers - they asked whether the destination was "a local array",
 * whether the size was "attacker controlled", and whether the index
 * was "attacker controlled".  A copy whose size is a CONSTANT and
 * whose destination has a KNOWN size was invisible to all three.</p>
 *
 * <p>Two numbers, two sources:</p>
 *
 * <ul>
 *   <li>the <b>static type</b> of the place - a {@code char[16]} field
 *       is sixteen bytes, and the front end keeps that type even when
 *       the struct lives on the heap;</li>
 *   <li>the <b>allocation</b> the pointer points at - {@code malloc(50)}
 *       is fifty bytes, and the definition chain has to be followed
 *       to reach the number.</li>
 * </ul>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c121-r336-copy-into-field} - the size of the WHOLE
 *       object written into a field of it (the stack form);</li>
 *   <li>{@code c121-r336-copy-into-array} - the same, into a local
 *       array;</li>
 *   <li>{@code c122-r336-copy-into-heap} - the copy writes more than
 *       the allocation holds;</li>
 *   <li>{@code c122-r336-copy-into-heap-field} - the field of a heap
 *       object, reached through the pointer.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * shape, the same code, and only the size changed - so the quiet half
 * measures this rule and not something else.</p>
 */
public final class R336MatrixCases {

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

    private R336MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
          + "extern void *memmove(void *d, const void *s, unsigned long n);\n"
          + "extern void *malloc(unsigned long n);\n";

    /** The struct the field shapes use: a 16-byte field and a pointer. */
    private static final String HOLDER =
            "typedef struct { char first[16]; void *second; } holder;\n";

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The size of the WHOLE object written into a field of it.
        out.add(cell("c121-r336-copy-into-field", "CWE-121",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                HOLDER
                + DECL
                + "void f(void) {\n"
                + "  holder s;\n"
                + "  memcpy(s.first, \"hello\", sizeof(s));\n"
                + "}\n"),
                "f",
                unit("a.c",
                HOLDER
                + DECL
                + "void f(void) {\n"
                + "  holder s;\n"
                + "  memcpy(s.first, \"hello\", sizeof(s.first));\n"
                + "}\n"),
                1, 0, null, null));

        // The same, into a local array.
        out.add(cell("c121-r336-copy-into-array", "CWE-121",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char buf[16];\n"
                + "  char src[100];\n"
                + "  memcpy(buf, src, 100);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char buf[16];\n"
                + "  char src[100];\n"
                + "  memcpy(buf, src, 16);\n"
                + "}\n"),
                1, 0, null, null));

        // The copy writes more than the allocation holds.
        out.add(cell("c122-r336-copy-into-heap", "CWE-122",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(50);\n"
                + "  char src[100];\n"
                + "  memcpy(data, src, 100);\n"
                + "}\n"),
                "f",
                unit("a.c",
                DECL
                + "void f(void) {\n"
                + "  char *data = (char *)malloc(100);\n"
                + "  char src[100];\n"
                + "  memcpy(data, src, 100);\n"
                + "}\n"),
                1, 0, null, null));

        // The field of a heap object, reached through the pointer.
        out.add(cell("c122-r336-copy-into-heap-field", "CWE-122",
                BufferBoundsNarrowChecker.class,
                unit("a.c",
                HOLDER
                + DECL
                + "void f(void) {\n"
                + "  holder *p = (holder *)malloc(sizeof(holder));\n"
                + "  memcpy(p->first, \"hello\", sizeof(*p));\n"
                + "}\n"),
                "f",
                unit("a.c",
                HOLDER
                + DECL
                + "void f(void) {\n"
                + "  holder *p = (holder *)malloc(sizeof(holder));\n"
                + "  memcpy(p->first, \"hello\", sizeof(p->first));\n"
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
