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
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;

/**
 * R343: the capability matrix, thirtieth edition - the implicit copy
 * constructor.
 *
 * <p>When a class declares no copy constructor, the compiler supplies
 * one, and it copies the members one by one.  A member that is a
 * POINTER is copied by value, so the copy and the original own the
 * same block - and the destructor releases it twice.  The Juliet
 * CWE-415 {@code no_copy_const} family is exactly that shape, and it
 * was silent.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c415-r343-implicit-copy-constructor} - the class
 *       declares no copy constructor, so the copy shares the
 *       member;</li>
 *   <li>{@code c415-r343-destructor-without-member-release} - the
 *       class declares no copy constructor, but its destructor
 *       releases no member, so there is no block to release
 *       twice.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, with the one thing that decides the verdict changed - the
 * copy constructor added, or the member release removed.</p>
 */
public final class R343MatrixCases {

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
                        String[] reportFiles, String reportFunction,
                        String[] quietFiles,
                        int reportCount, int quietCount) { }

    private R343MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern char *strcpy(char *dst, const char *src);\n";

    /** The class as it is in the reporting half: no copy constructor. */
    private static final String CLASS_NO_COPY =
            "class Holder {\n"
            + "public:\n"
            + "  Holder(const char *text) {\n"
            + "    this->data = new char[8];\n"
            + "    strcpy(this->data, text);\n"
            + "  }\n"
            + "  ~Holder() {\n"
            + "    delete [] data;\n"
            + "  }\n"
            + "private:\n"
            + "  char *data;\n"
            + "};\n";

    /** The same class with the copy constructor that copies the CONTENTS. */
    private static final String CLASS_WITH_COPY =
            "class Holder {\n"
            + "public:\n"
            + "  Holder(const char *text) {\n"
            + "    this->data = new char[8];\n"
            + "    strcpy(this->data, text);\n"
            + "  }\n"
            + "  Holder(Holder &other) {\n"
            + "    this->data = new char[8];\n"
            + "    strcpy(this->data, other.data);\n"
            + "  }\n"
            + "  ~Holder() {\n"
            + "    delete [] data;\n"
            + "  }\n"
            + "private:\n"
            + "  char *data;\n"
            + "};\n";

    /** The same class with a destructor that releases no member. */
    private static final String CLASS_NO_RELEASE =
            "class Holder {\n"
            + "public:\n"
            + "  Holder(const char *text) {\n"
            + "    this->data = new char[8];\n"
            + "    strcpy(this->data, text);\n"
            + "  }\n"
            + "  ~Holder() {\n"
            + "  }\n"
            + "private:\n"
            + "  char *data;\n"
            + "};\n";

    /** The function that holds the two objects. */
    private static final String USE =
            "void f(void) {\n"
            + "  Holder a(\"one\");\n"
            + "  Holder b(a);\n"
            + "}\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // The class declares no copy constructor: the copy shares the
        // member, and the destructor releases it twice.  The quiet
        // twin is the same class with a copy constructor that copies
        // the contents.
        out.add(cell("c415-r343-implicit-copy-constructor", "CWE-415",
                DoubleFreeChecker.class,
                unit("mini.cpp", DECL + CLASS_NO_COPY + USE),
                "f",
                unit("mini.cpp", DECL + CLASS_WITH_COPY + USE),
                1, 0));

        // The class declares no copy constructor, but its destructor
        // releases no member: there is no block to release twice.
        out.add(cell("c415-r343-destructor-without-member-release", "CWE-415",
                DoubleFreeChecker.class,
                unit("mini.cpp", DECL + CLASS_NO_COPY + USE),
                "f",
                unit("mini.cpp", DECL + CLASS_NO_RELEASE + USE),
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
                             String[] reportFiles, String reportFunction,
                             String[] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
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
