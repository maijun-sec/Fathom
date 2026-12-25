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
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R444: the capability matrix, hundred-and-twenty-ninth edition - the
 * buffer a callee writes into through a POINTER-TO-POINTER parameter.
 *
 * <p>A buffer does not have to travel back to the caller to be measured:
 * the caller can hand the callee the <em>address</em> of one of its
 * pointers, and the callee writes into the buffer that pointer names.</p>
 *
 * <pre>
 *   void sink(char **dataPtr) {          // the callee reads the inner
 *       char *data = *dataPtr;           // pointer out of the parameter
 *       memcpy(data, source, 11);        // and writes THROUGH it
 *   }
 *   void writer(void) {
 *       char *data = new char[10];       // ten bytes
 *       sink(&amp;data);                  // the address of the pointer
 *   }
 * </pre>
 *
 * <p>The write lands one dereference BELOW the parameter's pointee, and
 * that is a different place from the one a plain pointer parameter names.
 * The two sides of the call have to agree on the place: the callee says
 * "I write eleven bytes into the buffer behind my parameter", and the
 * caller says "the buffer my pointer names holds ten bytes".</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c122-r444-pointer-to-pointer} - the corpus's own shape: the
 *       callee copies one byte more than the buffer holds; the quiet half
 *       copies exactly as many bytes as the buffer holds.</li>
 *   <li>{@code c122-r444-pointer-to-pointer-crossfile} - the callee sits in
 *       another translation unit, so the statement has to cross the file
 *       boundary; the quiet half's callee copies fewer bytes than the
 *       buffer holds.</li>
 *   <li>{@code c122-r444-pointer-to-pointer-int} - the buffer holds
 *       ELEMENTS, not bytes: fifty ints are two hundred bytes, and the
 *       comparison has to be made in bytes; the quiet half copies exactly
 *       the two hundred bytes the buffer holds.</li>
 * </ul>
 *
 * <p>Every reporting half pins the function the finding has to sit on: the
 * copy is in the CALLEE, but the buffer that is too small belongs to the
 * CALLER, so the finding belongs to the caller.</p>
 */
public final class R444MatrixCases {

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

    private R444MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The corpus's own shape: the callee copies one byte more than
        //    the buffer holds; the quiet twin copies exactly as many.
        out.add(cell("c122-r444-pointer-to-pointer", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r444pointertopointer.cpp",
                        DECL
                        + "void r444_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"
                        + "void r444_writer(void) {\n"
                        + "  char *data = 0;\n"
                        + "  data = new char[10];\n"
                        + "  r444_sink(&data);\n"
                        + "}\n"},
                },
                "r444_writer",
                new String[][] {
                    {"r444pointertopointerquiet.cpp",
                        DECL
                        + "void r444_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 10);\n"
                        + "}\n"
                        + "void r444_writer(void) {\n"
                        + "  char *data = 0;\n"
                        + "  data = new char[10];\n"
                        + "  r444_sink(&data);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The callee sits in another translation unit; the quiet twin's
        //    callee copies fewer bytes than the buffer holds.
        out.add(cell("c122-r444-pointer-to-pointer-crossfile", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r444pointertopointercaller.cpp",
                        DECL
                        + "void r444_sink(char **dataPtr);\n"
                        + "void r444_writer(void) {\n"
                        + "  char *data = 0;\n"
                        + "  data = new char[10];\n"
                        + "  r444_sink(&data);\n"
                        + "}\n"},
                    {"r444pointertopointercallee.cpp",
                        DECL
                        + "void r444_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"},
                },
                "r444_writer",
                new String[][] {
                    {"r444pointertopointerquietcaller.cpp",
                        DECL
                        + "void r444_sink(char **dataPtr);\n"
                        + "void r444_writer(void) {\n"
                        + "  char *data = 0;\n"
                        + "  data = new char[10];\n"
                        + "  r444_sink(&data);\n"
                        + "}\n"},
                    {"r444pointertopointerquietcallee.cpp",
                        DECL
                        + "void r444_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 5);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The buffer holds ELEMENTS: fifty ints are two hundred bytes,
        //    and the comparison has to be made in bytes.
        out.add(cell("c122-r444-pointer-to-pointer-int", "CWE-122",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r444pointertopointerint.cpp",
                        DECL
                        + "void r444_sink(int **dataPtr) {\n"
                        + "  int *data = *dataPtr;\n"
                        + "  int source[100];\n"
                        + "  memcpy(data, source, 400);\n"
                        + "}\n"
                        + "void r444_writer(void) {\n"
                        + "  int *data = 0;\n"
                        + "  data = new int[50];\n"
                        + "  r444_sink(&data);\n"
                        + "}\n"},
                },
                "r444_writer",
                new String[][] {
                    {"r444pointertopointerintquiet.cpp",
                        DECL
                        + "void r444_sink(int **dataPtr) {\n"
                        + "  int *data = *dataPtr;\n"
                        + "  int source[100];\n"
                        + "  memcpy(data, source, 200);\n"
                        + "}\n"
                        + "void r444_writer(void) {\n"
                        + "  int *data = 0;\n"
                        + "  data = new int[50];\n"
                        + "  r444_sink(&data);\n"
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
     * The guard of the round: a shape that must stay SILENT.
     *
     * <p>The new channel judges the write that lands BEHIND the pointer
     * the argument holds, and the argument has to be the ADDRESS of one
     * of the caller's pointers.  A pointer VALUE is another thing
     * entirely: the callee would then write into the buffer below the
     * caller's buffer, and the program says nothing about that buffer.
     * So the shape stays silent - and a case that pins that silence is
     * what catches a relaxation that turns it into a finding.</p>
     *
     * <p>These cases are NOT cells: a cell has a reporting half and a
     * quiet half, and this one has only a quiet side.</p>
     *
     * @return the guard cases of the round
     */
    public static List<MiniCase> guards() {
        List<MiniCase> out = new ArrayList<>();
        out.add(MiniCase.builder("c122-r444-pointer-value-not-the-place",
                "CWE-122", OutOfBoundsChecker.class)
                .expect(0)
                .file("r444pointervalue.cpp",
                        DECL
                        + "void r444_sink(char **dataPtr) {\n"
                        + "  char *data = *dataPtr;\n"
                        + "  char source[11] = \"AAAAAAAAAA\";\n"
                        + "  memcpy(data, source, 11);\n"
                        + "}\n"
                        + "void r444_writer(void) {\n"
                        + "  char *data = 0;\n"
                        + "  data = new char[10];\n"
                        + "  r444_sink(data);\n"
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
