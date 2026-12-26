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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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
import io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker;

/**
 * R449: the capability matrix, hundred-and-thirty-fourth edition - a slot
 * exists from the first instruction, its CONTENTS do not.
 *
 * <p>An aggregate local lowers to a stack slot:</p>
 *
 * <pre>
 *   struct S s;          -&gt;  s_0 = alloca struct S{...}, s
 *   printInt(s.a);      -&gt;  field_0 = extractvalue s_0, 0
 * </pre>
 *
 * <p>The slot is there from the start, so the old rule took the {@code Alloca}
 * as evidence that the variable was initialised and never questioned the
 * field read - the whole CWE-457 struct / class family was silent.</p>
 *
 * <p>The two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c457-r449-aggregate-slot} - the C shape: a struct local, a
 *       member read, and nothing written;</li>
 *   <li>{@code c457-r449-class-slot} - the C++ shape: the same question
 *       about a class object.</li>
 * </ul>
 *
 * <p>And the guards pin the two ways the contents ARE defined: a field write
 * and a whole-object assignment.</p>
 */
public final class R449MatrixCases {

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

    private R449MatrixCases() { }

    /** The C struct of the cells. */
    private static final String STRUCT_DECL =
            "struct TwoInts { int intOne; int intTwo; };\n"
            + "extern void use(int v);\n";

    /**
     * The C++ class of the cells.
     *
     * <p>A real class, with the {@code public:} section the Juliet corpus
     * uses ({@code std_testcase.h}: {@code class TwoIntsClass}) - the
     * point of the cell is the C++ shape, not a C struct in a {@code .cpp}
     * file.</p>
     */
    private static final String CLASS_DECL =
            "class TwoInts { public: int intOne; int intTwo; };\n"
            + "extern void use(int v);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The C shape: a struct local whose member is read before
        //    anything wrote it.  The slot exists; the contents do not.
        out.add(cell("c457-r449-aggregate-slot", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r449slot.c",
                        STRUCT_DECL
                        + "void r449_slot(void) {\n"
                        + "  struct TwoInts data;\n"
                        + "  use(data.intOne);\n"
                        + "}\n"},
                },
                "r449_slot",
                new String[][] {
                    {"r449slotquiet.c",
                        STRUCT_DECL
                        + "void r449_slot(void) {\n"
                        + "  struct TwoInts data;\n"
                        + "  data.intOne = 1;\n"
                        + "  use(data.intOne);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The C++ shape: the same question about a class object.
        out.add(cell("c457-r449-class-slot", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r449class.cpp",
                        CLASS_DECL
                        + "void r449_class(void) {\n"
                        + "  TwoInts data;\n"
                        + "  use(data.intOne);\n"
                        + "}\n"},
                },
                "r449_class",
                new String[][] {
                    {"r449classquiet.cpp",
                        CLASS_DECL
                        + "void r449_class(void) {\n"
                        + "  TwoInts data;\n"
                        + "  data.intOne = 1;\n"
                        + "  use(data.intOne);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The REFERENCE shape: the caller hands its object over, and
        //    the CALLEE decides what happens to the content.
        //
        //    The reporting half is the callee that writes nothing; the
        //    quiet half is the callee that fills the fields.  The two
        //    halves differ ONLY in the callee - which is the point: the
        //    caller's own body is identical.
        out.add(cell("c457-r449-reference-write", "CWE-457",
                UninitializedReadChecker.class,
                new String[][] {
                    {"r449refbad.cpp",
                        CLASS_DECL
                        + "void r449_ref_source(TwoInts &data) {\n"
                        + "  ;  /* the callee writes nothing */\n"
                        + "}\n"
                        + "void r449_ref_bad(void) {\n"
                        + "  TwoInts data;\n"
                        + "  r449_ref_source(data);\n"
                        + "  use(data.intOne);\n"
                        + "}\n"},
                },
                "r449_ref_bad",
                new String[][] {
                    {"r449refgood.cpp",
                        CLASS_DECL
                        + "void r449_ref_source(TwoInts &data) {\n"
                        + "  data.intOne = 1;\n"
                        + "  data.intTwo = 2;\n"
                        + "}\n"
                        + "void r449_ref_good(void) {\n"
                        + "  TwoInts data;\n"
                        + "  r449_ref_source(data);\n"
                        + "  use(data.intOne);\n"
                        + "}\n"},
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
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    c.rule(), c.checker())
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }

    /**
     * The guards of the round: shapes whose CONTENTS are defined even though
     * no field write is visible next to the read.
     *
     * <ul>
     *   <li>the WHOLE object was assigned ({@code struct S s = other;}) -
     *       the contents came with the assignment;</li>
     *   <li>the slot has STATIC storage duration - it is zero-initialised
     *       before the program starts.</li>
     * </ul>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c457-r449-whole-assignment",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r449copy.c",
                        STRUCT_DECL
                        + "void r449_copy(void) {\n"
                        + "  struct TwoInts other;\n"
                        + "  other.intOne = 1;\n"
                        + "  other.intTwo = 2;\n"
                        + "  struct TwoInts data = other;\n"
                        + "  use(data.intOne);\n"
                        + "}\n")
                .build());
        out.add(MiniCase.builder("c457-r449-static-slot",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r449static.c",
                        STRUCT_DECL
                        + "void r449_static(void) {\n"
                        + "  static struct TwoInts data;\n"
                        + "  use(data.intOne);\n"
                        + "}\n")
                .build());
        // The callee writes the object as a WHOLE: nothing is known about
        // the fields afterwards, so the read cannot be called uninitialised
        // - and it cannot be called initialised either.
        out.add(MiniCase.builder("c457-r449-whole-reference-write",
                "CWE-457", UninitializedReadChecker.class)
                .expect(0)
                .file("r449whole.cpp",
                        CLASS_DECL
                        + "void r449_whole_source(TwoInts &data) {\n"
                        + "  TwoInts other;\n"
                        + "  other.intOne = 1;\n"
                        + "  other.intTwo = 2;\n"
                        + "  data = other;\n"
                        + "}\n"
                        + "void r449_whole(void) {\n"
                        + "  TwoInts data;\n"
                        + "  r449_whole_source(data);\n"
                        + "  use(data.intOne);\n"
                        + "}\n")
                .build());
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
