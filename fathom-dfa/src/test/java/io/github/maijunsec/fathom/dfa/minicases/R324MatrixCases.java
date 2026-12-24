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
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R324: the capability matrix, eleventh edition - the taint that crosses a
 * per-element copy.
 *
 * <p>The tenth edition ended with no debt.  This edition asks about the
 * taint that a <b>copy loop</b> carries: {@code copy[n] = buf[n];} hands
 * the data over one element at a time, so the taint sits on an
 * <em>element</em> of the copy, and the array as a value stays clean -
 * the other elements of it are clean too, and the engine keeps the
 * element taint on the element precisely so that they do not get
 * dragged into the finding.</p>
 *
 * <p>Three cells carry the copy:</p>
 *
 * <ul>
 *   <li>the copy and the sink in the same unit - the taint has to reach
 *       the sink through the element;</li>
 *   <li>the copy with a constant index - the element is known, so this
 *       is the shape that says whether the LOOP is the hard part;</li>
 *   <li>the copy in the callee and the sink in the callee, with the
 *       caller handing over the dirty buffer - the finding has to sit
 *       on the CALLER, because the caller is the one that owns the
 *       taint.</li>
 * </ul>
 *
 * <p>Two cells carry what the round could not finish, and they are
 * written down as debts rather than left implicit:</p>
 *
 * <ul>
 *   <li>the buffer the sink reads, when a loop overwrites it - the
 *       whole-array taint has no element granularity, so the overwrite
 *       cannot clear it and the engine reports a program that is
 *       correct;</li>
 *   <li>the copy one hop further down the chain - the caller's taint
 *       is a fact about the WHOLE object, the callee's summary names an
 *       ELEMENT of it, and the two do not meet.</li>
 * </ul>
 */
public final class R324MatrixCases {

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

    private R324MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The copy loop and the sink in the same unit.  The reporting
        // half reads the data from a source; the quiet half reads it
        // from a buffer the program filled with constants - the same
        // shape, and the copy carries nothing in it.
        out.add(cell("c78-r324-copy-loop", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "#include <stdio.h>\n"
                + "#include <stdlib.h>\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  if (fgets(buf, 64, stdin) == 0) { return; }\n"
                + "  char copy[64];\n"
                + "  int n = 0;\n"
                + "  while (n < 63 && buf[n] != 0) { copy[n] = buf[n]; n = n + 1; }\n"
                + "  copy[n] = 0;\n"
                + "  system(copy);\n"
                + "}\n"),
                "r324_s",
                unit("a.c",
                "#include <stdio.h>\n"
                + "#include <stdlib.h>\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  buf[0] = 'a';\n"
                + "  buf[1] = 0;\n"
                + "  char copy[64];\n"
                + "  int n = 0;\n"
                + "  while (n < 63 && buf[n] != 0) { copy[n] = buf[n]; n = n + 1; }\n"
                + "  copy[n] = 0;\n"
                + "  system(copy);\n"
                + "}\n"),
                1, 0, null, null));

        // The same copy with a CONSTANT index: no loop, so the element
        // is known.  This is the control that says the loop is the hard
        // part - the constant shape was already found.
        out.add(cell("c78-r324-copy-const", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "#include <stdio.h>\n"
                + "#include <stdlib.h>\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  if (fgets(buf, 64, stdin) == 0) { return; }\n"
                + "  char copy[64];\n"
                + "  copy[0] = buf[0];\n"
                + "  system(copy);\n"
                + "}\n"),
                "r324_s",
                unit("a.c",
                "#include <stdio.h>\n"
                + "#include <stdlib.h>\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  buf[0] = 'a';\n"
                + "  buf[1] = 0;\n"
                + "  char copy[64];\n"
                + "  copy[0] = buf[0];\n"
                + "  system(copy);\n"
                + "}\n"),
                1, 0, null, null));

        // The copy in the CALLEE.  The caller owns the taint - it is the
        // one that read the data - so the finding has to sit on the
        // caller, and the callee must not report the same defect a
        // second time.
        out.add(cell("c78-r324-copy-xfile", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "#include <stdio.h>\n"
                + "extern void r324_mid(char *in);\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  if (fgets(buf, 64, stdin) == 0) { return; }\n"
                + "  r324_mid(buf);\n"
                + "}\n",
                "b.c",
                "#include <stdlib.h>\n"
                + "void r324_mid(char *in) {\n"
                + "  char buf[64];\n"
                + "  int n = 0;\n"
                + "  while (n < 63 && in[n] != 0) { buf[n] = in[n]; n = n + 1; }\n"
                + "  buf[n] = 0;\n"
                + "  system(buf);\n"
                + "}\n"),
                "r324_s",
                unit("a.c",
                "#include <stdio.h>\n"
                + "extern void r324_mid(char *in);\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  buf[0] = 'a';\n"
                + "  buf[1] = 0;\n"
                + "  r324_mid(buf);\n"
                + "}\n",
                "b.c",
                "#include <stdlib.h>\n"
                + "void r324_mid(char *in) {\n"
                + "  char buf[64];\n"
                + "  int n = 0;\n"
                + "  while (n < 63 && in[n] != 0) { buf[n] = in[n]; n = n + 1; }\n"
                + "  buf[n] = 0;\n"
                + "  system(buf);\n"
                + "}\n"),
                1, 0, null, null));

        // The buffer the SINK reads.  The two halves differ by the one
        // thing the cell is about: the reporting half hands the dirty
        // buffer straight to the sink, the quiet half overwrites it
        // first, so the program is correct.
        //
        // This is a debt: the whole-array taint has no element
        // granularity, so the overwrite cannot clear it, and the engine
        // reports the quiet half.
        out.add(cell("c78-r324-sink-buffer", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "#include <stdio.h>\n"
                + "#include <stdlib.h>\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  if (fgets(buf, 64, stdin) == 0) { return; }\n"
                + "  system(buf);\n"
                + "}\n"),
                "r324_s",
                unit("a.c",
                "#include <stdio.h>\n"
                + "#include <stdlib.h>\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  if (fgets(buf, 64, stdin) == 0) { return; }\n"
                + "  int n = 0;\n"
                + "  while (n < 63 && buf[n] != 0) { buf[n] = 'x'; n = n + 1; }\n"
                + "  system(buf);\n"
                + "}\n"),
                1, 1, null, null));

        // The copy one hop FURTHER down the chain: the caller, the unit
        // that copies, and the unit that holds the sink.
        //
        // This is a debt: the caller's taint is a fact about the WHOLE
        // object, the middle unit's summary names an ELEMENT of it, and
        // a whole-object taint does not reach an element - the rule
        // cannot be added either, because the whole-object fact also
        // arises when ONE element is dirty and the rest are clean.
        out.add(cell("c78-r324-three-units", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "#include <stdio.h>\n"
                + "extern void r324_mid(char *in);\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  if (fgets(buf, 64, stdin) == 0) { return; }\n"
                + "  r324_mid(buf);\n"
                + "}\n",
                "b.c",
                "extern void r324_low(char *in);\n"
                + "void r324_mid(char *in) {\n"
                + "  char buf[64];\n"
                + "  int n = 0;\n"
                + "  while (n < 63 && in[n] != 0) { buf[n] = in[n]; n = n + 1; }\n"
                + "  buf[n] = 0;\n"
                + "  r324_low(buf);\n"
                + "}\n",
                "c.c",
                "#include <stdlib.h>\n"
                + "void r324_low(char *in) {\n"
                + "  system(in);\n"
                + "}\n"),
                null,
                unit("a.c",
                "#include <stdio.h>\n"
                + "extern void r324_mid(char *in);\n"
                + "void r324_s(void) {\n"
                + "  char buf[64];\n"
                + "  buf[0] = 'a';\n"
                + "  buf[1] = 0;\n"
                + "  r324_mid(buf);\n"
                + "}\n",
                "b.c",
                "extern void r324_low(char *in);\n"
                + "void r324_mid(char *in) {\n"
                + "  char buf[64];\n"
                + "  int n = 0;\n"
                + "  while (n < 63 && in[n] != 0) { buf[n] = in[n]; n = n + 1; }\n"
                + "  buf[n] = 0;\n"
                + "  r324_low(buf);\n"
                + "}\n",
                "c.c",
                "#include <stdlib.h>\n"
                + "void r324_low(char *in) {\n"
                + "  system(in);\n"
                + "}\n"),
                0, 0, null, null));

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
