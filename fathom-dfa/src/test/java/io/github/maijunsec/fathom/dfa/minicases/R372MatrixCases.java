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

import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R372: a merge inherits the kinds of the values that arrive at it.
 *
 * <p>The allocation kind used to be a property of a NAME, and a name
 * holds one kind at a time.  The two arms of a branch define two
 * different SSA versions of the same variable, and the merge produces a
 * third one that may carry either kind - so the last write won, and the
 * release after the merge saw one arm and never the other.  That is why
 * every control-flow variant of the Juliet CWE-590 family (the flow 12
 * shapes) stayed silent while the straight-line one reported.</p>
 *
 * <pre>
 *   char *data = NULL;
 *   if (flag) {
 *     char local = 'A';
 *     data = &amp;local;      // a stack address
 *   } else {
 *     data = new char;       // a heap object
 *   }
 *   delete data;             // may give back a stack address
 * </pre>
 *
 * <p>The kinds now live on the SSA VERSION, and a merge inherits the
 * union of the kinds that arrive at it.  The union is a MAY set: the
 * release may see any of the kinds, so a kind that contradicts the
 * release is a potential flaw - which is what the Juliet label says
 * ("POTENTIAL FLAW: possibly deallocating memory allocated on the
 * stack").</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c590-r372-merge-stack-and-heap} - the merged value may be
 *       a stack address and the release is {@code delete};</li>
 *   <li>{@code c590-r372-merge-free-stack-and-malloc} - the C form: the
 *       merged value may be a stack array and the release is
 *       {@code free};</li>
 *   <li>{@code c590-r372-merge-copy} - the merged value is COPIED before
 *       the release, so the copy has to carry the kinds;</li>
 *   <li>{@code c590-r372-merge-new-and-array} - the merged value may be a
 *       scalar or an array allocation, and {@code delete} only matches
 *       the scalar one.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the deciding fact changed - the second arm allocates the same way
 * as the first one, so the merge carries a single kind and the release
 * matches it.</p>
 */
public final class R372MatrixCases {

    private R372MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern int r372Flag;\n";

    /** The declarations the C form needs. */
    private static final String DECL_C =
            "extern int r372Flag;\n"
            + "extern void *malloc(unsigned long n);\n"
            + "extern void free(void *p);\n";

    /**
     * The cells of the round.
     *
     * @param id             the cell's name
     * @param reportSource   the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportMessage  the fragment the finding's message carries
     * @param reportFunction the function a finding has to sit on
     * @param quietSource    the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String reportSource, int reportCount,
                        String reportMessage, String reportFunction,
                        String quietSource, int quietCount) { }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the merge may be a STACK address ───────────────────────────
        // One arm points at a local of the function's frame, the other at
        // an object on the heap, and the release gives the memory back.
        // The twin allocates on the heap in both arms, so the merge
        // carries one kind and the release matches it.
        out.add(new Cell("c590-r372-merge-stack-and-heap",
                DECL
                + "void r372_merge() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    char local = 'A';\n"
                + "    data = &local;\n"
                + "  } else {\n"
                + "    data = new char;\n"
                + "  }\n"
                + "  delete data;\n"
                + "}\n",
                1, "STACK memory", "r372_merge",
                DECL
                + "void r372_merge() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    data = new char;\n"
                + "  } else {\n"
                + "    data = new char;\n"
                + "  }\n"
                + "  delete data;\n"
                + "}\n",
                0));

        // ── the C form: the merge may be a STACK array ─────────────────
        // The same shape with the C allocator and `free`, so the rule is
        // not about one release form.
        out.add(new Cell("c590-r372-merge-free-stack-and-malloc",
                DECL_C
                + "void r372_merge_c() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    char buffer[8];\n"
                + "    buffer[0] = 'A';\n"
                + "    data = buffer;\n"
                + "  } else {\n"
                + "    data = (char *)malloc(8);\n"
                + "  }\n"
                + "  free(data);\n"
                + "}\n",
                1, "STACK memory", "r372_merge_c",
                DECL_C
                + "void r372_merge_c() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    data = (char *)malloc(8);\n"
                + "  } else {\n"
                + "    data = (char *)malloc(8);\n"
                + "  }\n"
                + "  free(data);\n"
                + "}\n",
                0));

        // ── the merged value is COPIED before the release ──────────────
        // The release does not name the merged variable but a copy of it,
        // so the copy has to carry the kinds the merge inherited.
        out.add(new Cell("c590-r372-merge-copy",
                DECL
                + "void r372_merge_copy() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    char local = 'A';\n"
                + "    data = &local;\n"
                + "  } else {\n"
                + "    data = new char;\n"
                + "  }\n"
                + "  char *copy = data;\n"
                + "  delete copy;\n"
                + "}\n",
                1, "STACK memory", "r372_merge_copy",
                DECL
                + "void r372_merge_copy() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    data = new char;\n"
                + "  } else {\n"
                + "    data = new char;\n"
                + "  }\n"
                + "  char *copy = data;\n"
                + "  delete copy;\n"
                + "}\n",
                0));

        // ── the merge may be a SCALAR or an ARRAY allocation ───────────
        // `delete` matches the scalar form only, so a merge of the two
        // forms may release an array with the wrong form.  The array
        // form is in the FIRST arm on purpose: a checker that keeps one
        // kind per NAME reads the last write, and the last write has to
        // be the scalar one - otherwise the cell would pass on the old
        // side for the wrong reason and would pin nothing.
        out.add(new Cell("c590-r372-merge-new-and-array",
                DECL
                + "void r372_merge_array() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    data = new char[8];\n"
                + "  } else {\n"
                + "    data = new char;\n"
                + "  }\n"
                + "  delete data;\n"
                + "}\n",
                1, "new[] allocation", "r372_merge_array",
                DECL
                + "void r372_merge_array() {\n"
                + "  char *data = NULL;\n"
                + "  if (r372Flag) {\n"
                + "    data = new char;\n"
                + "  } else {\n"
                + "    data = new char;\n"
                + "  }\n"
                + "  delete data;\n"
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
            out.add(MiniCase.builder(c.id() + "-report", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(c.reportCount())
                    .message(c.reportMessage())
                    .function(c.reportFunction())
                    .file(c.id() + ".cpp", c.reportSource())
                    .build());
            out.add(MiniCase.builder(c.id() + "-quiet", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(c.quietCount())
                    .file(c.id() + "-quiet.cpp", c.quietSource())
                    .build());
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
            out.add(MiniCase.builder(c.id() + "-report", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(0)
                    .file(c.id() + ".cpp", c.reportSource())
                    .build());
            out.add(MiniCase.builder(c.id() + "-quiet", "CWE-590",
                    FreeNonHeapChecker.class)
                    .expect(0)
                    .file(c.id() + "-quiet.cpp", c.quietSource())
                    .build());
        }
        return out;
    }
}
