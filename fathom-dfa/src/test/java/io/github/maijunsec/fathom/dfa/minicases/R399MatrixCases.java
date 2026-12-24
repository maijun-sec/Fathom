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
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;

/**
 * R399: the capability matrix, eighty-fifth edition - the member the
 * constructor may leave NULL and the destructor dereferences.
 *
 * <p>A constructor that stores the result of an unchecked allocation
 * into a member, and a destructor that reads that member without a NULL
 * check, is a null pointer dereference waiting for the allocation to
 * fail.  Neither end can see the defect on its own: the constructor
 * does not dereference the member, and the destructor does not know
 * where the member's value came from - the value was stored by another
 * method of the same class.</p>
 *
 * <p>The Juliet CWE-690 flow 83 and 84 families are that shape:</p>
 *
 * <pre>
 *   CWE690_..._83_bad::CWE690_..._83_bad(char *dataCopy) {
 *       data = dataCopy;
 *       data = (char *)calloc(20, sizeof(char));   // the unchecked return value
 *   }
 *   CWE690_..._83_bad::~CWE690_..._83_bad() {
 *       strcpy(data, "Initialize");                // the dereference, unguarded
 *   }
 * </pre>
 *
 * <p>What links the two ends is the member's own identity - the
 * class-field key ({@code Class.field}), which the front end gives both
 * sides.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r399-member-ctor-dtor} - the member itself is
 *       dereferenced, and the object sits on the STACK.  Its quiet half
 *       is the TWIN: the same code with a destructor that checks the
 *       member first.</li>
 *   <li>{@code c476-r399-member-ctor-dtor-heap} - the same, with the
 *       object on the HEAP.  The IR lowers that shape differently
 *       ({@code new C(arg)} is an allocation, not a call), so the two
 *       readings have to be two.</li>
 *   <li>{@code c476-r399-member-element} - the destructor reads the
 *       member THROUGH an element ({@code data[0] = 5}), which is a
 *       step on the member and not the member itself.</li>
 * </ul>
 *
 * <p>The classes are defined OUT OF LINE, in a file that does not
 * declare them - the shape the corpus has, where the class lives in a
 * header the parser never read.  That matters: the parser then sees
 * {@code data} as a plain identifier, and the member's identity is the
 * name the constructor and the destructor share.</p>
 */
public final class R399MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param rule           the rule the cell belongs to
     * @param checker        the checker that has to judge the shape
     * @param reportFiles    the translation units of the reporting shape
     * @param reportFunction the function the finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param reportCount    how many findings the reporting shape has
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String rule, Class<? extends Checker> checker,
                        String[][] reportFiles, String reportFunction,
                        String[][] quietFiles,
                        int reportCount, int quietCount) { }

    private R399MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *calloc(unsigned long n, unsigned long size);\n"
            + "extern int strcpy(char *dst, const char *src);\n";

    /** The two classes, as the CALLER's file declares them. */
    private static final String CLASSES =
            "class r399_bad {\n"
            + "public:\n"
            + "  r399_bad(char *dataCopy);\n"
            + "  ~r399_bad();\n"
            + "private:\n"
            + "  char *data;\n"
            + "};\n"
            + "class r399_good {\n"
            + "public:\n"
            + "  r399_good(char *dataCopy);\n"
            + "  ~r399_good();\n"
            + "private:\n"
            + "  char *data;\n"
            + "};\n";

    /**
     * The bad class: the constructor stores an unchecked allocation, and
     * the destructor uses the member without looking at it.
     */
    private static final String BAD_CLASS =
            "r399_bad::r399_bad(char *dataCopy) {\n"
            + "  data = dataCopy;\n"
            + "  data = (char *)calloc(20, 1);\n"
            + "}\n"
            + "r399_bad::~r399_bad() {\n"
            + "  strcpy(data, \"x\");\n"
            + "}\n";

    /** The good class: the destructor checks the member first. */
    private static final String GOOD_CLASS =
            "r399_good::r399_good(char *dataCopy) {\n"
            + "  data = dataCopy;\n"
            + "  data = (char *)calloc(20, 1);\n"
            + "}\n"
            + "r399_good::~r399_good() {\n"
            + "  if (data != 0) {\n"
            + "    strcpy(data, \"x\");\n"
            + "  }\n"
            + "}\n";

    /**
     * The bad class whose destructor reads the member THROUGH an
     * element: the step is on the member, and the member is what is
     * read.
     */
    private static final String BAD_CLASS_ELEMENT =
            "r399_bad::r399_bad(char *dataCopy) {\n"
            + "  data = dataCopy;\n"
            + "  data = (char *)calloc(20, 1);\n"
            + "}\n"
            + "r399_bad::~r399_bad() {\n"
            + "  data[0] = 5;\n"
            + "}\n";

    /** The good twin of the element shape. */
    private static final String GOOD_CLASS_ELEMENT =
            "r399_good::r399_good(char *dataCopy) {\n"
            + "  data = dataCopy;\n"
            + "  data = (char *)calloc(20, 1);\n"
            + "}\n"
            + "r399_good::~r399_good() {\n"
            + "  if (data != 0) {\n"
            + "    data[0] = 5;\n"
            + "  }\n"
            + "}\n";

    /** The caller that builds the object on the stack. */
    private static final String CALLER_STACK =
            "void r399_path() {\n"
            + "  char *data = 0;\n"
            + "  r399_bad badObject(data);\n"
            + "}\n";

    /** The caller that builds the good object on the stack. */
    private static final String CALLER_STACK_GOOD =
            "void r399_path() {\n"
            + "  char *data = 0;\n"
            + "  r399_good goodObject(data);\n"
            + "}\n";

    /** The caller that builds the object on the heap. */
    private static final String CALLER_HEAP =
            "void r399_path() {\n"
            + "  char *data = 0;\n"
            + "  r399_bad *badObject = new r399_bad(data);\n"
            + "  delete badObject;\n"
            + "}\n";

    /** The caller that builds the good object on the heap. */
    private static final String CALLER_HEAP_GOOD =
            "void r399_path() {\n"
            + "  char *data = 0;\n"
            + "  r399_good *goodObject = new r399_good(data);\n"
            + "  delete goodObject;\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape the round is about: the member itself is
        // dereferenced, and the object sits on the stack.  The quiet half
        // is the TWIN: the same code with a destructor that checks the
        // member before it uses it.
        out.add(cell("c476-r399-member-ctor-dtor", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r399bad.cpp", DECL + BAD_CLASS},
                    {"r399good.cpp", DECL + GOOD_CLASS},
                    {"r399caller.cpp", DECL + CLASSES + CALLER_STACK},
                },
                "r399_path",
                new String[][] {
                    {"r399bad.cpp", DECL + BAD_CLASS},
                    {"r399good.cpp", DECL + GOOD_CLASS},
                    {"r399caller.cpp", DECL + CLASSES + CALLER_STACK_GOOD},
                },
                1, 0));

        // ── the same, with the object on the heap.  `new C(arg)` is an
        // ALLOCATION in the IR, not a call, so the construction has to be
        // read in a second shape.
        out.add(cell("c476-r399-member-ctor-dtor-heap", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r399bad.cpp", DECL + BAD_CLASS},
                    {"r399good.cpp", DECL + GOOD_CLASS},
                    {"r399caller.cpp", DECL + CLASSES + CALLER_HEAP},
                },
                "r399_path",
                new String[][] {
                    {"r399bad.cpp", DECL + BAD_CLASS},
                    {"r399good.cpp", DECL + GOOD_CLASS},
                    {"r399caller.cpp", DECL + CLASSES + CALLER_HEAP_GOOD},
                },
                1, 0));

        // ── the destructor reads the member THROUGH an element: the step
        // is on the member, and the member is what is read.
        out.add(cell("c476-r399-member-element", "CWE-476",
                NullPtrDereferenceChecker.class,
                new String[][] {
                    {"r399bad.cpp", DECL + BAD_CLASS_ELEMENT},
                    {"r399good.cpp", DECL + GOOD_CLASS_ELEMENT},
                    {"r399caller.cpp", DECL + CLASSES + CALLER_STACK},
                },
                "r399_path",
                new String[][] {
                    {"r399bad.cpp", DECL + BAD_CLASS_ELEMENT},
                    {"r399good.cpp", DECL + GOOD_CLASS_ELEMENT},
                    {"r399caller.cpp", DECL + CLASSES + CALLER_STACK_GOOD},
                },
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
                    .function(c.reportFunction())
                    .memberCallName();
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount())
                    .memberCallName();
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[][] reportFiles, String reportFunction,
                             String[][] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
    }
}
