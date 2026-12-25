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
 * R435: the capability matrix, hundred-and-twentieth edition - the pointer
 * that starts BEFORE the buffer it names.
 *
 * <p>The corpus writes the pointer before its buffer like this:</p>
 *
 * <pre>
 *   char * dataBuffer = (char *)ALLOCA(100);
 *   data = dataBuffer - 8;
 *   badSink(data);
 * </pre>
 *
 * <p>The pointer names a region that is <b>eight bytes shorter</b> than the
 * allocation it came from, and the helper writes into that region.  The
 * copy at the call site knows the offset - the engine has had that path
 * since R49/R367 - but the copy that happens <em>inside</em> a helper did
 * not: the caller asked "how big is the buffer my argument names?", and the
 * answer was the size of the allocation, with the offset left out.  So the
 * hundred bytes the helper writes fitted the hundred bytes of the
 * allocation, and the family was silent.</p>
 *
 * <p>Four cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r435-underwrite-memcpy} - the copy of bytes into the
 *       region the offset names.</li>
 *   <li>{@code c119-r435-underwrite-strcpy} - the copy of a string, whose
 *       size is the length of its source.</li>
 *   <li>{@code c119-r435-underwrite-alloca} - the buffer comes from the
 *       stack allocator rather than from a declared array.</li>
 *   <li>{@code c119-r435-underwrite-chain} - the pointer travels through two
 *       helpers before the copy happens.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is that the pointer is <em>not</em>
 * moved before the buffer.</p>
 */
public final class R435MatrixCases {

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

    private R435MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
            + "extern char *strcpy(char *d, const char *s);\n"
            + "extern char *strncpy(char *d, const char *s, unsigned long n);\n"
            + "extern void *memset(void *s, int c, unsigned long n);\n"
            + "extern void *alloca(unsigned long n);\n";

    /**
     * The buffer of twenty bytes, the pointer that starts four bytes before
     * it, and the helper the pointer is handed to.
     *
     * @param sink  the copy the helper makes
     * @param owner the function that owns the buffer
     */
    private static String owner(String sink, String owner) {
        return DECL + sink + owner;
    }

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── The copy of bytes into the region the offset names.
        out.add(cell("c119-r435-underwrite-memcpy", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r435underwritememcpy.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  memcpy(data, source, 20);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char dataBuffer[20];\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer - 4;\n"
                        + "    r435_sink(data);\n"
                        + "  }\n"
                        + "}\n")},
                },
                "r435_writer",
                new String[][] {
                    {"r435underwritememcpyquiet.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  memcpy(data, source, 20);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char dataBuffer[20];\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer;\n"
                        + "    r435_sink(data);\n"
                        + "  }\n"
                        + "}\n")},
                },
                1, 0));

        // ── The copy of a string: its size is the length of the source.
        out.add(cell("c119-r435-underwrite-strcpy", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r435underwritestrcpy.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  strcpy(data, source);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char dataBuffer[20];\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer - 4;\n"
                        + "    r435_sink(data);\n"
                        + "  }\n"
                        + "}\n")},
                },
                "r435_writer",
                new String[][] {
                    {"r435underwritestrcpyquiet.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  strcpy(data, source);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char dataBuffer[20];\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer;\n"
                        + "    r435_sink(data);\n"
                        + "  }\n"
                        + "}\n")},
                },
                1, 0));

        // ── The buffer comes from the stack allocator.
        out.add(cell("c119-r435-underwrite-alloca", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r435underwritealloca.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  memcpy(data, source, 20);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char * dataBuffer = (char *)alloca(20);\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer - 4;\n"
                        + "    r435_sink(data);\n"
                        + "  }\n"
                        + "}\n")},
                },
                "r435_writer",
                new String[][] {
                    {"r435underwriteallocaquiet.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  memcpy(data, source, 20);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char * dataBuffer = (char *)alloca(20);\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer;\n"
                        + "    r435_sink(data);\n"
                        + "  }\n"
                        + "}\n")},
                },
                1, 0));

        // ── The pointer travels through two helpers before the copy.
        out.add(cell("c119-r435-underwrite-chain", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r435underwritechain.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  strncpy(data, source, 20);\n"
                        + "}\n"
                        + "static void r435_mid(char * data) {\n"
                        + "  r435_sink(data);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char dataBuffer[20];\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer - 4;\n"
                        + "    r435_mid(data);\n"
                        + "  }\n"
                        + "}\n")},
                },
                "r435_writer",
                new String[][] {
                    {"r435underwritechainquiet.c",
                        owner("static void r435_sink(char * data) {\n"
                        + "  char source[20];\n"
                        + "  memset(source, 'C', 19);\n"
                        + "  source[19] = '\\0';\n"
                        + "  strncpy(data, source, 20);\n"
                        + "}\n"
                        + "static void r435_mid(char * data) {\n"
                        + "  r435_sink(data);\n"
                        + "}\n",
                        "void r435_writer(void) {\n"
                        + "  char dataBuffer[20];\n"
                        + "  memset(dataBuffer, 'A', 19);\n"
                        + "  dataBuffer[19] = '\\0';\n"
                        + "  {\n"
                        + "    char * data = dataBuffer;\n"
                        + "    r435_mid(data);\n"
                        + "  }\n"
                        + "}\n")},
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

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[][] reportFiles, String reportFunction,
                             String[][] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
    }
}
