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
 * R359: the capability matrix, forty-sixth edition - the struct that
 * comes back from a callee that made the taint ITSELF.
 *
 * <pre>
 *   static struct box mk(void) { struct box b; char buf[64];
 *     read(0, buf, 64); b.text = buf; return b; }
 *   void f(void) { struct box b; b = mk(); system(b.text); }
 * </pre>
 *
 * <p>The taint does not come from the caller's argument; the callee
 * reads the source itself.  The summary of the return value knows it
 * (the field carries a taint "from elsewhere"), but the GATE that
 * decides whether the function is worth scanning looked for a source
 * in the function's own body - and there is none.  The gate dropped
 * the whole function, so the finding never happened.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c78-r359-struct-returned-selfmade} - the callee made
 *       the taint itself; the twin hands back a clean member;</li>
 *   <li>{@code c78-r359-struct-returned-other-member} - the caller
 *       reads the member the callee dirtied; the twin reads the other
 *       member, which was never written.</li>
 * </ul>
 */
public final class R359MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id           the cell's name
     * @param rule         the rule the cell belongs to
     * @param checker      the checker that has to judge the shape
     * @param reportFiles  the translation units of the reporting shape
     * @param quietFiles   the translation units of the quiet shape
     * @param reportCount  how many findings the reporting shape has
     * @param quietCount   how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles,
                        String[] quietFiles,
                        int reportCount, int quietCount) { }

    private R359MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "struct box { char *text; char *other; };\n";

    /** The message the command-execution sink carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The callee reads the source itself and hands the struct back. */
    private static final String SELF_MADE =
            "static struct box mk(void) { struct box b; char buf[64]; "
            + "read(0, buf, 64); b.text = buf; return b; }\n";

    /** The twin: the callee hands back a CLEAN member. */
    private static final String CLEAN =
            "static struct box mk(void) { struct box b; "
            + "b.text = \"constant\"; return b; }\n";

    /** The caller reads the member the callee dirtied. */
    private static final String CALLER_DIRTY =
            "void f(void) { struct box b; b = mk(); system(b.text); }\n";

    /** The caller reads the OTHER member: it was never written. */
    private static final String CALLER_OTHER =
            "void f(void) { struct box b; b = mk(); system(b.other); }\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The struct comes back from a callee that made the taint.
        out.add(cell("c78-r359-struct-returned-selfmade",
                "CWE-78", TaintChecker.class,
                unit("r359self.cpp", DECL + SELF_MADE + CALLER_DIRTY),
                unit("r359clean.cpp", DECL + CLEAN + CALLER_DIRTY),
                1, 0));

        // Only the member the callee wrote carries the taint.
        out.add(cell("c78-r359-struct-returned-other-member",
                "CWE-78", TaintChecker.class,
                unit("r359dirty.cpp", DECL + SELF_MADE + CALLER_DIRTY),
                unit("r359other.cpp", DECL + SELF_MADE + CALLER_OTHER),
                1, 0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .message(MSG);
            for (String[] f : filesOf(c.reportFiles())) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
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

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[] reportFiles, String[] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, quietFiles,
                reportCount, quietCount);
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
