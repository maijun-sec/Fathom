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

import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;

/**
 * R383: the release travels through a branch.
 *
 * <p>The control-flow family of CWE-415 (the Juliet flow 12: "Control
 * flow: if(globalReturnsTrueOrFalse())") releases a block on one path
 * and then releases the <em>merged</em> value of the two paths:</p>
 *
 * <pre>
 *   void bad() {
 *       char *data = NULL;
 *       if (globalReturnsTrueOrFalse()) {
 *           data = (char *)malloc(100);
 *           free(data);          // the first release - this path only
 *       } else {
 *           data = (char *)malloc(100);
 *       }
 *       if (globalReturnsTrueOrFalse()) {
 *           free(data);          // the second release - of the merged value
 *       }
 *   }
 * </pre>
 *
 * <p>On the path that took the first branch the block is given back
 * twice, and the family calls that a defect ("Possibly freeing memory
 * twice").  The two releases sit in different blocks and the value the
 * second one releases is a <em>phi</em> - the merge of the two paths -
 * so the second release is the release of a value that one of the paths
 * already released.</p>
 *
 * <p>Two facts made the engine miss it, and both are about the
 * <em>path</em>:</p>
 *
 * <ul>
 *   <li>the "the variable was re-allocated after the first release"
 *       test walked the instruction stream, and the allocation of the
 *       <em>other</em> arm comes after the first release in that
 *       stream - the two arms are exclusive, so that allocation never
 *       happens after the release;</li>
 *   <li>the two releases of the good side - the two arms of one branch
 *       - are two <em>equal</em> instructions (the TAC records compare
 *       by value), and the map that says which block an instruction is
 *       in had them share one key: the later one overwrote the earlier
 *       one's block, so the mutual-exclusion test could not see that
 *       only one of the two arms runs.</li>
 * </ul>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r383-branch-merge} - the corpus flow 12 shape, and
 *       its TWIN: the first branch does not release the block;</li>
 *   <li>{@code c415-r383-mutually-exclusive} - the release after the
 *       branch is a second release of the same block, and its TWIN: the
 *       second release sits in the other arm, so only one of them
 *       runs;</li>
 *   <li>{@code c415-r383-realloc-after} - the TWIN of a re-allocation
 *       between the two releases: the two releases give back two
 *       different blocks;</li>
 *   <li>{@code c415-r383-null-in-other-arm} - the NULL of the other arm
 *       does not turn the second release into a release of NULL, and
 *       its TWIN: the NULL is on the path of the release.</li>
 * </ul>
 */
public final class R383MatrixCases {

    private R383MatrixCases() { }

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction,
                        String[][] quietFiles, int quietCount) { }

    /** The declarations every unit shares. */
    private static final String DECL =
            "extern void free(void *p);\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern int globalReturnsTrueOrFalse();\n";

    /**
     * The control-flow shape: the first branch releases the block, the
     * second one does not, and the merged value is released afterwards.
     *
     * @param name     the function's name
     * @param firstArm what the first branch does with the block
     * @return the source of the function
     */
    private static String branchMerge(String name, String firstArm) {
        return "void " + name + "()\n"
                + "{\n"
                + "    char *data = NULL;\n"
                + "    if (globalReturnsTrueOrFalse())\n"
                + "    {\n"
                + "        data = (char *)malloc(100);\n"
                + firstArm
                + "    }\n"
                + "    else\n"
                + "    {\n"
                + "        data = (char *)malloc(100);\n"
                + "    }\n"
                + "    if (globalReturnsTrueOrFalse())\n"
                + "    {\n"
                + "        free(data);\n"
                + "    }\n"
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the corpus flow 12 shape ─────────────────────────────────
        // The twin: the first branch does NOT release the block, so the
        // merged value is released once.
        out.add(new Cell("c415-r383-branch-merge",
                new String[][] {
                    { "r383_merge.c", DECL
                        + branchMerge("r383_bad", "        free(data);\n") },
                }, 1, "r383_bad",
                new String[][] {
                    { "r383_merge_quiet.c", DECL
                        + branchMerge("r383_bad", "") },
                }, 0));

        // ── the two arms of one branch ───────────────────────────────
        // The release after the branch is a second release of the same
        // block.  The twin: the second release sits in the other arm,
        // so only one of the two releases ever runs.
        //
        // The C++ form is the one that shows the bug: a `delete` is one
        // `Free` instruction, and the two of them are EQUAL records -
        // the map that says which block an instruction is in had them
        // share one key.
        out.add(new Cell("c415-r383-mutually-exclusive",
                new String[][] {
                    { "r383_exclusive.cpp",
                        "extern int globalReturnsTrueOrFalse();\n"
                        + "void r383_bad()\n"
                        + "{\n"
                        + "    char *data = new char;\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        delete data;\n"
                        + "    }\n"
                        + "    delete data;\n"
                        + "}\n" },
                }, 1, "r383_bad",
                new String[][] {
                    { "r383_exclusive_quiet.cpp",
                        "extern int globalReturnsTrueOrFalse();\n"
                        + "void r383_bad()\n"
                        + "{\n"
                        + "    char *data = new char;\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        delete data;\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        delete data;\n"
                        + "    }\n"
                        + "}\n" },
                }, 0));

        // ── a re-allocation BETWEEN the two releases ─────────────────
        // The twin: the two releases give back two different blocks.
        // This cell is a regression pin: it was green before the round
        // and it has to stay green.
        out.add(new Cell("c415-r383-realloc-after",
                new String[][] {
                    { "r383_realloc.c", DECL
                        + "void r383_bad()\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 1, "r383_bad",
                new String[][] {
                    { "r383_realloc_quiet.c", DECL
                        + "void r383_bad()\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 0));

        // ── the NULL of the other arm ────────────────────────────────
        // The NULL does not happen after the release - the two arms are
        // exclusive - so the second release still gives back the block.
        // The twin: the NULL is on the path of the release, and the
        // second release gives back NULL, which is a no-op.
        out.add(new Cell("c415-r383-null-in-other-arm",
                new String[][] {
                    { "r383_null.c", DECL
                        + "void r383_bad()\n"
                        + "{\n"
                        + "    char *data = NULL;\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        data = (char *)malloc(100);\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "    else\n"
                        + "    {\n"
                        + "        data = NULL;\n"
                        + "    }\n"
                        + "    if (globalReturnsTrueOrFalse())\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "}\n" },
                }, 1, "r383_bad",
                new String[][] {
                    { "r383_null_quiet.c", DECL
                        + "void r383_bad()\n"
                        + "{\n"
                        + "    char *data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "    data = NULL;\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 0));

        return out;
    }

    /**
     * The cells of the round, as mini cases.
     */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();
        for (Cell c : cells()) {
            MiniCase.Builder report = MiniCase.builder(c.id() + "-report",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(c.reportCount())
                    .message("FreeSink reached Freed")
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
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
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(0);
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-415", DoubleFreeChecker.class)
                    .expect(0);
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
