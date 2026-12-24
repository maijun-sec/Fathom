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

import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;

/**
 * R370: a merge does not inherit the freedom of the values it merges.
 *
 * <p>A value that is defined in one branch and read after the merge is
 * only defined on that branch - the other branch may never have run.  A
 * release inside the branch and a use after the merge is therefore a use
 * after free, and the straight-line shape says so while every control
 * flow shape stayed silent.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c416-r370-merge-freedom} - the release sits in an
 *       {@code if} and the use sits in a second one;</li>
 *   <li>{@code c416-r370-merge-two-loops} - the release sits in a loop
 *       and the use in a second one;</li>
 *   <li>{@code c416-r370-merge-switch} - the release sits in a
 *       {@code switch} case and the use sits after it;</li>
 *   <li>{@code c416-r370-merge-free-after} - the merge happens through
 *       a copy, so the release and the use name different variables.</li>
 * </ul>
 */
public final class R370MatrixCases {

    private R370MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int r370Flag;\nextern void r370_use(char c);\n";

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportSource   the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param quietSource    the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String reportSource, int reportCount,
                        String reportFunction, String quietSource,
                        int quietCount) { }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        out.add(new Cell("c416-r370-merge-freedom",
                DECL
                + "void r370_merge() {\n"
                + "  char *data = NULL;\n"
                + "  if (r370Flag) {\n"
                + "    data = new char;\n"
                + "    *data = 'A';\n"
                + "    delete data;\n"
                + "  }\n"
                + "  if (r370Flag) {\n"
                + "    r370_use(*data);\n"
                + "  }\n"
                + "}\n",
                1, "r370_merge",
                DECL
                + "void r370_merge() {\n"
                + "  char *data = NULL;\n"
                + "  if (r370Flag) {\n"
                + "    data = new char;\n"
                + "    *data = 'A';\n"
                + "  }\n"
                + "  if (r370Flag) {\n"
                + "    r370_use(*data);\n"
                + "  }\n"
                + "}\n",
                0));

        out.add(new Cell("c416-r370-merge-two-loops",
                DECL
                + "void r370_loops() {\n"
                + "  char *data = NULL;\n"
                + "  while (r370Flag) {\n"
                + "    data = new char;\n"
                + "    *data = 'A';\n"
                + "    delete data;\n"
                + "    break;\n"
                + "  }\n"
                + "  while (r370Flag) {\n"
                + "    r370_use(*data);\n"
                + "    break;\n"
                + "  }\n"
                + "}\n",
                1, "r370_loops",
                DECL
                + "void r370_loops() {\n"
                + "  char *data = NULL;\n"
                + "  while (r370Flag) {\n"
                + "    data = new char;\n"
                + "    *data = 'A';\n"
                + "    break;\n"
                + "  }\n"
                + "  while (r370Flag) {\n"
                + "    r370_use(*data);\n"
                + "    break;\n"
                + "  }\n"
                + "}\n",
                0));

        out.add(new Cell("c416-r370-merge-switch",
                DECL
                + "void r370_switch(int k) {\n"
                + "  char *data = NULL;\n"
                + "  switch (k) {\n"
                + "    case 1:\n"
                + "      data = new char;\n"
                + "      *data = 'A';\n"
                + "      delete data;\n"
                + "      break;\n"
                + "    default:\n"
                + "      break;\n"
                + "  }\n"
                + "  r370_use(*data);\n"
                + "}\n",
                1, "r370_switch",
                DECL
                + "void r370_switch(int k) {\n"
                + "  char *data = NULL;\n"
                + "  switch (k) {\n"
                + "    case 1:\n"
                + "      data = new char;\n"
                + "      *data = 'A';\n"
                + "      break;\n"
                + "    default:\n"
                + "      break;\n"
                + "  }\n"
                + "  r370_use(*data);\n"
                + "}\n",
                0));

        out.add(new Cell("c416-r370-merge-free-after",
                DECL
                + "void r370_after() {\n"
                + "  char *data = NULL;\n"
                + "  if (r370Flag) {\n"
                + "    data = new char;\n"
                + "    *data = 'A';\n"
                + "  }\n"
                + "  char *merged = data;\n"
                + "  delete data;\n"
                + "  r370_use(*merged);\n"
                + "}\n",
                0, "r370_after",
                DECL
                + "void r370_after() {\n"
                + "  char *data = NULL;\n"
                + "  if (r370Flag) {\n"
                + "    data = new char;\n"
                + "    *data = 'A';\n"
                + "    delete data;\n"
                + "  }\n"
                + "  char *merged = data;\n"
                + "  delete data;\n"
                + "  r370_use(*merged);\n"
                + "}\n",
                0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    "CWE-416", UseAfterFreeChecker.class)
                    .expect(c.reportCount())
                    .file(c.id() + ".cpp", c.reportSource());
            // The engine's message is composed of the fact kinds
            // ("PointerUse reached Freed"), and a cell that expects NO
            // finding asks for no message and for no function - there is
            // no finding to carry either.
            if (c.reportCount() > 0) {
                report.message("PointerUse reached Freed")
                      .function(c.reportFunction());
            }
            out.add(report.build());
            out.add(MiniCase.builder(c.id() + "-quiet", "CWE-416",
                    UseAfterFreeChecker.class)
                    .expect(c.quietCount())
                    .file(c.id() + "-quiet.cpp", c.quietSource())
                    .build());
        }
        return out;
    }
}
