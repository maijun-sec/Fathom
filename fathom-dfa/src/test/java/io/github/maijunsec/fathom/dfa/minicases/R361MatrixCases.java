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
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;

/**
 * R361: the capability matrix, forty-eighth edition - the allocation
 * kind of a class member has to reach the DESTRUCTOR's release.
 *
 * <pre>
 *   class Box { char *data; public: Box(char *d); ~Box(); };
 *   Box::Box(char *d) {
 *     data = d;                              // the caller's pointer
 *     data = (char *)calloc(100, 1);         // and then its own
 *   }
 *   Box::~Box() { delete [] data; }
 * </pre>
 *
 * <p>The destructor releases the member, and the release has to be
 * judged against the allocation the member holds.  The constructor is
 * the function that knows: it wrote the member.  Two things were
 * missing.</p>
 *
 * <ul>
 *   <li>The <b>release</b> was not a place the IR looked for the
 *       field.  The class-field key was stamped on the variables that
 *       carry the field through the operand-carrying instructions, and
 *       a deallocation was not one of them - so a destructor that
 *       released the member held the field and did not know it.</li>
 *   <li>The <b>constructor</b> wrote the field twice, and only the
 *       first write carried the key.  The write that decides what the
 *       field holds - the one that overwrites the caller's pointer with
 *       the constructor's own allocation - was the anonymous one.</li>
 * </ul>
 *
 * <p>The two cells carry the round, one for each direction of the
 * mismatch, and each of them has a twin that releases the member the
 * way its allocation asks for:</p>
 *
 * <ul>
 *   <li>{@code c762-r361-ctor-alloc-member} - the member holds a
 *       {@code calloc}, and the destructor releases it with
 *       {@code delete[]};</li>
 *   <li>{@code c762-r361-ctor-new-array-member} - the member holds a
 *       {@code new[]}, and the destructor releases it with
 *       {@code delete}.</li>
 * </ul>
 */
public final class R361MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param reportMessage  the message a finding has to carry
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, int reportCount, String reportFunction,
                        String reportMessage,
                        String[] quietFiles, int quietCount) { }

    private R361MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *calloc(unsigned long n, unsigned long size);\n"
            + "extern void free(void *p);\n";

    /** The class that carries the pointer. */
    private static final String CLASS =
            "class Box {\n"
            + "public:\n"
            + "    Box(char *d);\n"
            + "    ~Box();\n"
            + "private:\n"
            + "    char *data;\n"
            + "};\n";

    /** The constructor: it stores the caller's pointer first. */
    private static final String CTOR_PARAM =
            "Box::Box(char *d) {\n"
            + "    data = d;\n";

    /** The constructor's own allocation: it overwrites the member. */
    private static final String CTOR_CALLOC =
            "    data = (char *)calloc(100, 1);\n"
            + "}\n";

    /** The constructor's own array allocation. */
    private static final String CTOR_NEW_ARRAY =
            "    data = new char[100];\n"
            + "}\n";

    /** The destructor: the array form of the release. */
    private static final String DTOR_DELETE_ARRAY =
            "Box::~Box() {\n"
            + "    delete [] data;\n"
            + "}\n";

    /** The destructor: the scalar form of the release. */
    private static final String DTOR_DELETE =
            "Box::~Box() {\n"
            + "    delete data;\n"
            + "}\n";

    /** The destructor: the C release, which is right for a calloc. */
    private static final String DTOR_FREE =
            "Box::~Box() {\n"
            + "    free(data);\n"
            + "}\n";

    /** The message a release of a C heap pointer with `delete` carries. */
    private static final String MSG_NON_HEAP =
            "delete/delete[] called on non-heap (malloc/calloc) pointer";

    /** The message a release of an array with `delete` carries. */
    private static final String MSG_ARRAY_FORM =
            "delete (no []) called on new[] allocation";

    /** The function the finding has to sit on: the destructor. */
    private static final String DTOR = "~Box";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The member holds a C heap buffer and is released with delete[].
        out.add(cell("c762-r361-ctor-alloc-member", "CWE-762",
                FreeNonHeapChecker.class,
                unit("r361_calloc_delete_array.cpp",
                        DECL + CLASS + CTOR_PARAM + CTOR_CALLOC
                                + DTOR_DELETE_ARRAY),
                1, DTOR, MSG_NON_HEAP,
                unit("r361_calloc_free.cpp",
                        DECL + CLASS + CTOR_PARAM + CTOR_CALLOC
                                + DTOR_FREE),
                0));

        // The member holds an array and is released with delete.
        out.add(cell("c762-r361-ctor-new-array-member", "CWE-762",
                FreeNonHeapChecker.class,
                unit("r361_new_array_delete.cpp",
                        CLASS + CTOR_PARAM + CTOR_NEW_ARRAY + DTOR_DELETE),
                1, DTOR, MSG_ARRAY_FORM,
                unit("r361_new_array_delete_array.cpp",
                        CLASS + CTOR_PARAM + CTOR_NEW_ARRAY + DTOR_DELETE_ARRAY),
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
                    c.rule(), c.checker())
                    .expect(c.reportCount())
                    .message(c.reportMessage())
                    .function(c.reportFunction());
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
                             String[] reportFiles, int reportCount,
                             String reportFunction, String reportMessage,
                             String[] quietFiles, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportCount,
                reportFunction, reportMessage, quietFiles, quietCount);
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
