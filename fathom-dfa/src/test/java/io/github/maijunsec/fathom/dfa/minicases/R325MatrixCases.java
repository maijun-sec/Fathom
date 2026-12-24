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
 * R325: the capability matrix, twelfth edition - the taint that crosses a
 * merge.
 *
 * <p>The eleventh edition ended with two debts and no gap in the copy.
 * This edition asks about the <b>join</b>: the value one arm of a
 * branch assigned is read back after the merge, and the TAC names that
 * value with a fresh SSA name - a {@code Phi}.  The taint of the arm is
 * not a fact about the merged value, so the flow died at the join.</p>
 *
 * <p>Five cells, and they are five shapes of the same question - "does
 * the value that reaches the sink come out of a merge?":</p>
 *
 * <ul>
 *   <li>the merge of a switch's two arms;</li>
 *   <li>the merge of an if / else;</li>
 *   <li>the merge with ONE arm - the value the arm did not write is
 *       the one the function entered with;</li>
 *   <li>the merge of a PARAMETER - the taint is the caller's, and the
 *       finding has to sit on the caller;</li>
 *   <li>the merge a loop carries - the value the loop body writes on
 *       every iteration.</li>
 * </ul>
 *
 * <p>Each cell's two halves are the same shape, and the data decides:
 * the reporting half reads the data from a source, the quiet half from
 * a buffer the program filled with constants.</p>
 */
public final class R325MatrixCases {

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

    private R325MatrixCases() { }

    /** The cells of the round. */
    private static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The merge of a switch's two arms.
        out.add(cell("c78-r325-merge-switch", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern int system(const char *cmd);\n"
                + "void r325_s(int k) { char buf[64]; char *cmd;\n"
                + "  switch (k) { case 1: read(0, buf, 64); cmd = buf; break;\n"
                + "           default: cmd = \"x\"; break; }\n"
                + "  system(cmd); }\n"),
                "r325_s",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r325_s(int k) { char buf[64]; char *cmd;\n"
                + "  switch (k) { case 1: buf[0] = 'a'; buf[1] = 0; cmd = buf; break;\n"
                + "           default: cmd = \"x\"; break; }\n"
                + "  system(cmd); }\n"),
                1, 0, null, null));

        // The merge of an if / else.
        out.add(cell("c78-r325-merge-if-else", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern int system(const char *cmd);\n"
                + "void r325_s(int k) { char buf[64]; char *cmd;\n"
                + "  read(0, buf, 64);\n"
                + "  if (k) { cmd = buf; } else { cmd = \"x\"; }\n"
                + "  system(cmd); }\n"),
                "r325_s",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r325_s(int k) { char buf[64]; char *cmd;\n"
                + "  buf[0] = 'a'; buf[1] = 0;\n"
                + "  if (k) { cmd = buf; } else { cmd = \"x\"; }\n"
                + "  system(cmd); }\n"),
                1, 0, null, null));

        // The merge with ONE arm: the value the arm did not write is the
        // one the function entered with.
        out.add(cell("c78-r325-merge-if-only", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern int system(const char *cmd);\n"
                + "void r325_s(int k) { char buf[64]; char *cmd;\n"
                + "  read(0, buf, 64);\n"
                + "  if (k) { cmd = buf; }\n"
                + "  system(cmd); }\n"),
                "r325_s",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r325_s(int k) { char buf[64]; char *cmd;\n"
                + "  buf[0] = 'a'; buf[1] = 0;\n"
                + "  if (k) { cmd = buf; }\n"
                + "  system(cmd); }\n"),
                1, 0, null, null));

        // The merge of a PARAMETER.  The taint is the caller's, and the
        // finding has to sit on the caller - the helper must not report
        // the caller's defect a second time.
        out.add(cell("c78-r325-merge-param", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern void r325_mid(char *in, int k);\n"
                + "void r325_s(void) { char buf[64];\n"
                + "  read(0, buf, 64);\n"
                + "  r325_mid(buf, 1); }\n",
                "b.c",
                "extern int system(const char *cmd);\n"
                + "void r325_mid(char *in, int k) { char *cmd;\n"
                + "  if (k) { cmd = in; } else { cmd = \"x\"; }\n"
                + "  system(cmd); }\n"),
                "r325_s",
                unit("a.c",
                "extern void r325_mid(char *in, int k);\n"
                + "void r325_s(void) { char buf[64];\n"
                + "  buf[0] = 'a'; buf[1] = 0;\n"
                + "  r325_mid(buf, 1); }\n",
                "b.c",
                "extern int system(const char *cmd);\n"
                + "void r325_mid(char *in, int k) { char *cmd;\n"
                + "  if (k) { cmd = in; } else { cmd = \"x\"; }\n"
                + "  system(cmd); }\n"),
                1, 0, null, null));

        // The merge a LOOP carries: the value the body writes on every
        // iteration.
        out.add(cell("c78-r325-merge-loop", "CWE-78",
                TaintChecker.class,
                unit("a.c",
                "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern int system(const char *cmd);\n"
                + "void r325_s(void) { char buf[64]; char *cmd = \"x\";\n"
                + "  read(0, buf, 64);\n"
                + "  for (int i = 0; i < 4; i = i + 1) { cmd = buf; }\n"
                + "  system(cmd); }\n"),
                "r325_s",
                unit("a.c",
                "extern int system(const char *cmd);\n"
                + "void r325_s(void) { char buf[64]; char *cmd = \"x\";\n"
                + "  for (int i = 0; i < 4; i = i + 1) { cmd = \"y\"; }\n"
                + "  system(cmd); }\n"),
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
