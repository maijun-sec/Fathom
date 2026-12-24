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
 * R381: the constructor releases a member the destructor releases too.
 *
 * <p>A class whose constructor releases one of its members and whose
 * destructor releases the same member releases that block twice: the
 * object is constructed once and destroyed once.</p>
 *
 * <pre>
 *   class Bad {
 *   public:
 *       char *data;
 *       Bad(char *d) { data = d; data = (char *)malloc(100); free(data); }
 *       ~Bad() { free(data); }
 *   };
 *   void bad() {
 *       char *d = 0;
 *       Bad b(d);            // the constructor releases the member
 *   }                        // the destructor releases it again
 * </pre>
 *
 * <p>This is the Juliet CWE-415 flow 83 shape ("data passed to class
 * constructor and destructor by declaring the class object on the
 * stack"), and flow 84 is the same shape with the object on the heap.</p>
 *
 * <p>The member is a member because the CLASS says so: the field names
 * and the field types come from the class's own type.  The type of the
 * variable the destructor releases is no help - the front end does not
 * know the type of a member there - so the pointer test is made on the
 * class's field type.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r381-constructor-destructor} - the corpus flow 83
 *       shape, and its TWIN: the constructor does not release the
 *       member, so the block is released once;</li>
 *   <li>{@code c415-r381-heap-object} - the corpus flow 84 shape, where
 *       the object is created with {@code new} and deleted, so the
 *       front end keeps the destructor call;</li>
 *   <li>{@code c415-r381-delete-member} - the same shape with the C++
 *       {@code delete[]} form of the release;</li>
 *   <li>{@code c415-r381-other-member} - a class with TWO members: the
 *       constructor and the destructor release the SAME one of them, so
 *       the class has a member that is not involved at all;</li>
 *   <li>{@code c415-r381-declared-elsewhere} - the corpus shape: the
 *       class declaration is in another file, so the parser never saw
 *       it - the member's type comes out as {@code int} and the class
 *       has no field list at all;</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with the one fact that decides the verdict changed - the constructor
 * does not release the member, the destructor does not release it, or
 * the destructor releases another member.  Either way the block is
 * released once, and there is no double free.</p>
 */
public final class R381MatrixCases {

    private R381MatrixCases() { }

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
            + "extern void *malloc(unsigned long n);\n";

    /**
     * The class: its constructor releases the member, and its destructor
     * releases it again.
     *
     * @param name     the class's name
     * @param release  what the constructor does with the member
     * @param destroy  what the destructor does with the member
     * @return the source of the class
     */
    private static String klass(String name, String release, String destroy) {
        return "class " + name + "\n"
                + "{\n"
                + "public:\n"
                + "    char *data;\n"
                + "    " + name + "(char *d)\n"
                + "    {\n"
                + "        data = d;\n"
                + "        data = (char *)malloc(100);\n"
                + release
                + "    }\n"
                + "    ~" + name + "()\n"
                + "    {\n"
                + destroy
                + "    }\n"
                + "};\n";
    }

    /**
     * The caller: it constructs the object, and the object is destroyed
     * when the scope ends.
     *
     * @param name  the caller's name
     * @param heap  whether the object is created with new
     * @return the source of the caller
     */
    private static String caller(String name, String klass, boolean heap) {
        return "void " + name + "()\n"
                + "{\n"
                + "    char *d = 0;\n"
                + (heap ? "    " + klass + " *b = new " + klass + "(d);\n"
                          + "    delete b;\n"
                        : "    " + klass + " b(d);\n")
                + "}\n";
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the object is on the stack ───────────────────────────────
        // The twin: the constructor does not release the member - the
        // block is released once.
        out.add(new Cell("c415-r381-constructor-destructor",
                new String[][] {
                    { "r381_stack.cpp", DECL
                        + klass("R381Bad", "        free(data);\n",
                                "        free(data);\n")
                        + caller("r381_caller", "R381Bad", false) },
                }, 1, "r381_caller",
                new String[][] {
                    { "r381_stack_quiet.cpp", DECL
                        + klass("R381Bad", "        (void)data;\n",
                                "        free(data);\n")
                        + caller("r381_caller", "R381Bad", false) },
                }, 0));

        // ── the object is on the heap ────────────────────────────────
        // The front end keeps the destructor call here, so the finding
        // sits on it.  The twin: the destructor does not release.
        out.add(new Cell("c415-r381-heap-object",
                new String[][] {
                    { "r381_heap.cpp", DECL
                        + klass("R381Bad", "        free(data);\n",
                                "        free(data);\n")
                        + caller("r381_caller", "R381Bad", true) },
                }, 1, "r381_caller",
                new String[][] {
                    { "r381_heap_quiet.cpp", DECL
                        + klass("R381Bad", "        free(data);\n",
                                "        (void)data;\n")
                        + caller("r381_caller", "R381Bad", true) },
                }, 0));

        // ── the release is a C++ delete[] ───────────────────────────
        // The same shape with the other form of the release.
        out.add(new Cell("c415-r381-delete-member",
                new String[][] {
                    { "r381_delete.cpp", DECL
                        + "class R381Bad\n"
                        + "{\n"
                        + "public:\n"
                        + "    char *data;\n"
                        + "    R381Bad(char *d)\n"
                        + "    {\n"
                        + "        data = d;\n"
                        + "        data = new char[100];\n"
                        + "        delete [] data;\n"
                        + "    }\n"
                        + "    ~R381Bad()\n"
                        + "    {\n"
                        + "        delete [] data;\n"
                        + "    }\n"
                        + "};\n"
                        + caller("r381_caller", "R381Bad", false) },
                }, 1, "r381_caller",
                new String[][] {
                    { "r381_delete_quiet.cpp", DECL
                        + "class R381Bad\n"
                        + "{\n"
                        + "public:\n"
                        + "    char *data;\n"
                        + "    R381Bad(char *d)\n"
                        + "    {\n"
                        + "        data = d;\n"
                        + "        data = new char[100];\n"
                        + "        (void)data;\n"
                        + "    }\n"
                        + "    ~R381Bad()\n"
                        + "    {\n"
                        + "        delete [] data;\n"
                        + "    }\n"
                        + "};\n"
                        + caller("r381_caller", "R381Bad", false) },
                }, 0));

        // ── the destructor releases ANOTHER member ───────────────────
        // The two releases give back two different blocks.
        out.add(new Cell("c415-r381-other-member",
                new String[][] {
                    { "r381_other.cpp", DECL
                        + "class R381Bad\n"
                        + "{\n"
                        + "public:\n"
                        + "    char *data;\n"
                        + "    char *other;\n"
                        + "    R381Bad(char *d)\n"
                        + "    {\n"
                        + "        data = d;\n"
                        + "        data = (char *)malloc(100);\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "    ~R381Bad()\n"
                        + "    {\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "};\n"
                        + caller("r381_caller", "R381Bad", false) },
                }, 1, "r381_caller",
                new String[][] {
                    { "r381_other_quiet.cpp", DECL
                        + "class R381Bad\n"
                        + "{\n"
                        + "public:\n"
                        + "    char *data;\n"
                        + "    char *other;\n"
                        + "    R381Bad(char *d)\n"
                        + "    {\n"
                        + "        data = d;\n"
                        + "        data = (char *)malloc(100);\n"
                        + "        free(data);\n"
                        + "    }\n"
                        + "    ~R381Bad()\n"
                        + "    {\n"
                        + "        free(other);\n"
                        + "    }\n"
                        + "};\n"
                        + caller("r381_caller", "R381Bad", false) },
                }, 0));

        // ── the class is declared in ANOTHER file ────────────────────
        // The corpus shape: the class declaration sits in a header the
        // parser never read, so the member's type comes out as `int` and
        // the class has no field list at all.  The identity of the member
        // has to come from somewhere else.
        //
        // The twin: the constructor does not release the member.
        out.add(new Cell("c415-r381-declared-elsewhere",
                new String[][] {
                    { "r381_decl.cpp", DECL
                        + "class R381Bad\n"
                        + "{\n"
                        + "public:\n"
                        + "    char *data;\n"
                        + "    R381Bad(char *d);\n"
                        + "    ~R381Bad();\n"
                        + "};\n"
                        + caller("r381_caller", "R381Bad", false) },
                    { "r381_impl.cpp", DECL
                        + "R381Bad::R381Bad(char *d)\n"
                        + "{\n"
                        + "    data = d;\n"
                        + "    data = (char *)malloc(100);\n"
                        + "    free(data);\n"
                        + "}\n"
                        + "R381Bad::~R381Bad()\n"
                        + "{\n"
                        + "    free(data);\n"
                        + "}\n" },
                }, 1, "r381_caller",
                new String[][] {
                    { "r381_decl_quiet.cpp", DECL
                        + "class R381Bad\n"
                        + "{\n"
                        + "public:\n"
                        + "    char *data;\n"
                        + "    R381Bad(char *d);\n"
                        + "    ~R381Bad();\n"
                        + "};\n"
                        + caller("r381_caller", "R381Bad", false) },
                    { "r381_impl_quiet.cpp", DECL
                        + "R381Bad::R381Bad(char *d)\n"
                        + "{\n"
                        + "    data = d;\n"
                        + "    data = (char *)malloc(100);\n"
                        + "}\n"
                        + "R381Bad::~R381Bad()\n"
                        + "{\n"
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
                    .message("double free")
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
