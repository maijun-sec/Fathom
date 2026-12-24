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
 * R433: the capability matrix, hundred-and-eighteenth edition - the length
 * of a WIDE string, and the unit of the statement a callee makes.
 *
 * <p>The value of a string literal is the literal's SOURCE TEXT: for a wide
 * literal the whole spelling ({@code "L\"...\""}), for a narrow one the body
 * with its escapes undecoded.  The length that the reader derives from that
 * value is the length of the TEXT, not the length of the STRING - and the
 * width of the string never reaches the table that holds wide lengths, so
 * the wide table is left with the element count of the array instead.</p>
 *
 * <p>The TYPE of a string literal is the array of its characters, and its
 * length is the decoded length plus the terminator - so the type is the
 * fact the reader needs: the length of the string and the width it is
 * measured in.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r433-wide-chain} - the WIDE pointer travels through ONE
 *       helper: the statement of the callee is in bytes, and the capacity of
 *       the buffer is in bytes too.</li>
 *   <li>{@code c119-r433-wide-length} - the wide copy in ONE function: the
 *       length of the literal is the length of its content.</li>
 *   <li>{@code c119-r433-wide-escape} - the wide literal with an ESCAPE:
 *       the length of the content, not the length of the text.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how much room the destination
 * has.</p>
 */
public final class R433MatrixCases {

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

    private R433MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern wchar_t *wcscpy(wchar_t *d, const wchar_t *s);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── ONE helper between the owner and the copy, and the string is
        //    WIDE: the statement of the callee is in bytes, and so is the
        //    capacity of the buffer.
        out.add(cell("c119-r433-wide-chain", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r433widechain.c",
                        DECL
                        + "static void r433_sink(wchar_t * data) {\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcscpy(data, source);\n"
                        + "}\n"
                        + "static void r433_mid(wchar_t * data) {\n"
                        + "  r433_sink(data);\n"
                        + "}\n"
                        + "void r433_writer(void) {\n"
                        + "  wchar_t buf[10];\n"
                        + "  r433_mid(buf);\n"
                        + "}\n"},
                },
                "r433_writer",
                new String[][] {
                    {"r433widechainquiet.c",
                        DECL
                        + "static void r433_sink(wchar_t * data) {\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcscpy(data, source);\n"
                        + "}\n"
                        + "static void r433_mid(wchar_t * data) {\n"
                        + "  r433_sink(data);\n"
                        + "}\n"
                        + "void r433_writer(void) {\n"
                        + "  wchar_t buf[11];\n"
                        + "  r433_mid(buf);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The wide copy in ONE function: the length of the literal is the
        //    length of its CONTENT (ten characters), not the length of its
        //    spelling (thirteen).
        out.add(cell("c119-r433-wide-length", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r433widelength.c",
                        DECL
                        + "void r433_writer(void) {\n"
                        + "  wchar_t buf[10];\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcscpy(buf, source);\n"
                        + "}\n"},
                },
                "r433_writer",
                new String[][] {
                    {"r433widelengthquiet.c",
                        DECL
                        + "void r433_writer(void) {\n"
                        + "  wchar_t buf[11];\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcscpy(buf, source);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The wide literal with an ESCAPE: L"A\nB" is THREE characters,
        //    and the text of the literal is seven.
        out.add(cell("c119-r433-wide-escape", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r433widescape.c",
                        DECL
                        + "void r433_writer(void) {\n"
                        + "  wchar_t buf[3];\n"
                        + "  wchar_t source[4] = L\"A\\nB\";\n"
                        + "  wcscpy(buf, source);\n"
                        + "}\n"},
                },
                "r433_writer",
                new String[][] {
                    {"r433widescapequiet.c",
                        DECL
                        + "void r433_writer(void) {\n"
                        + "  wchar_t buf[4];\n"
                        + "  wchar_t source[4] = L\"A\\nB\";\n"
                        + "  wcscpy(buf, source);\n"
                        + "}\n"},
                },
                1, 0));

        // ── The wide copy into an ALLOCATED buffer: the size of an
        //    allocation is in BYTES and the length of the source is in
        //    ELEMENTS, so the two have to meet before they are compared.
        out.add(cell("c119-r433-wide-alloca", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r433widealloca.c",
                        DECL
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r433_writer(void) {\n"
                        + "  wchar_t *buf = (wchar_t *)alloca(10 * sizeof(wchar_t));\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcscpy(buf, source);\n"
                        + "}\n"},
                },
                "r433_writer",
                new String[][] {
                    {"r433wideallocaquiet.c",
                        DECL
                        + "extern void *alloca(unsigned long n);\n"
                        + "void r433_writer(void) {\n"
                        + "  wchar_t *buf = (wchar_t *)alloca(11 * sizeof(wchar_t));\n"
                        + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                        + "  wcscpy(buf, source);\n"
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

    /** One cell of the round. */
    private static Cell cell(String id, String rule, Class<? extends Checker> checker,
                             String[][] reportFiles, String reportFunction,
                             String[][] quietFiles,
                             int reportCount, int quietCount) {
        return new Cell(id, rule, checker, reportFiles, reportFunction,
                quietFiles, reportCount, quietCount);
    }
}
