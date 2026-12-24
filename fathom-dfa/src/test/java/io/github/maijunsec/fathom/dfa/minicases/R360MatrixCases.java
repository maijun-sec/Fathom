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
 * R360: the capability matrix, forty-seventh edition - the allocation
 * kind of a class member has to reach the destructor.
 *
 * <pre>
 *   class Box { char *data; public: Box(char *d); ~Box(); };
 *   Box::Box(char *d) { data = d; }
 *   Box::~Box() { for (; *data != '\0'; data++) {} free(data); }
 *   void f() { char *p = (char *)malloc(100); p[0] = 0; Box b(p); }
 * </pre>
 *
 * <p>The release of the member happens in the destructor, and the
 * allocation happens in the caller - three functions, one logical
 * buffer.  The destructor knows nothing about the allocation: its own
 * body has no {@code malloc}, and the member it releases is a name it
 * holds, not a buffer it saw.</p>
 *
 * <p>The link that carries the allocation kind across the two
 * functions is the CLASS FIELD: the IR names the member the same way
 * in the constructor that stores into it and in the destructor that
 * releases it.  Without the link the destructor has no kind for the
 * release, the release is skipped before it can be judged, and the
 * whole shape stays silent - the Juliet CWE-761 flows 83 and 84 are
 * this shape, and they were silent.</p>
 *
 * <p>Two cells carry the round, and each of them has a twin that
 * releases the member at the START of the buffer - the same shape,
 * legal, and it has to stay silent:</p>
 *
 * <ul>
 *   <li>{@code c761-r360-ctor-dtor-member} - the object on the stack;</li>
 *   <li>{@code c761-r360-ctor-dtor-member-heap} - the object on the
 *       heap, so the constructor is called by the {@code new} and the
 *       constructor's arguments have to reach it that way too.</li>
 * </ul>
 */
public final class R360MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function a finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[] reportFiles, int reportCount, String reportFunction,
                        String[] quietFiles, int quietCount) { }

    private R360MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *malloc(unsigned long size);\n"
            + "extern void free(void *ptr);\n";

    /** The class that carries the pointer. */
    private static final String CLASS =
            "class Box {\n"
            + "public:\n"
            + "    Box(char *d);\n"
            + "    ~Box();\n"
            + "private:\n"
            + "    char *data;\n"
            + "};\n";

    /** The constructor: it stores what the caller handed over. */
    private static final String CTOR =
            "Box::Box(char *d) {\n"
            + "    data = d;\n"
            + "}\n";

    /** The destructor: it advances the member and releases it. */
    private static final String DTOR_ADVANCED =
            "Box::~Box() {\n"
            + "    for (; *data != '\\0'; data++) {\n"
            + "    }\n"
            + "    free(data);\n"
            + "}\n";

    /** The twin: the member is released at the START of the buffer. */
    private static final String DTOR_AT_START =
            "Box::~Box() {\n"
            + "    free(data);\n"
            + "}\n";

    /** The caller: the object lives on the stack. */
    private static final String CALLER_STACK =
            "void f(void) {\n"
            + "    char *p = (char *)malloc(100);\n"
            + "    p[0] = '\\0';\n"
            + "    Box b(p);\n"
            + "}\n";

    /** The caller: the object lives on the heap. */
    private static final String CALLER_HEAP =
            "void f(void) {\n"
            + "    char *p = (char *)malloc(100);\n"
            + "    p[0] = '\\0';\n"
            + "    Box *b = new Box(p);\n"
            + "    delete b;\n"
            + "}\n";

    /** The message the release of an advanced pointer carries. */
    private static final String MSG =
            "free() called on advanced pointer (not at start of buffer)";

    /** The function the finding has to sit on: the destructor. */
    private static final String DTOR = "~Box";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The object on the stack: the constructor is called directly.
        out.add(cell("c761-r360-ctor-dtor-member", "CWE-761",
                FreeNonHeapChecker.class,
                unit("r360_c761_stack.cpp",
                        DECL + CLASS + CTOR + DTOR_ADVANCED + CALLER_STACK),
                1, DTOR,
                unit("r360_c761_stack_quiet.cpp",
                        DECL + CLASS + CTOR + DTOR_AT_START + CALLER_STACK),
                0));

        // The object on the heap: the constructor is called by the
        // `new`, so its arguments have to reach it that way too.
        out.add(cell("c761-r360-ctor-dtor-member-heap", "CWE-761",
                FreeNonHeapChecker.class,
                unit("r360_c761_heap.cpp",
                        DECL + CLASS + CTOR + DTOR_ADVANCED + CALLER_HEAP),
                1, DTOR,
                unit("r360_c761_heap_quiet.cpp",
                        DECL + CLASS + CTOR + DTOR_AT_START + CALLER_HEAP),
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
                    .message(MSG)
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
                             String reportFunction,
                             String[] quietFiles, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportCount,
                reportFunction, quietFiles, quietCount);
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
