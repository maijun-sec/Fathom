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
 * R426: the capability matrix, hundred-and-thirteenth edition - the element
 * COUNT of an allocated buffer, on the out-of-bounds side.
 *
 * <p>An allocation says how many BYTES it hands out, and a wide length is
 * measured in ELEMENTS:</p>
 *
 * <pre>
 *   wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));
 *   wchar_t dest[50] = L"";
 *   wcsncat(dest, data, wcslen(data));   // the length of data is 100
 * </pre>
 *
 * <p>The size of that copy is the length of {@code data}, and the length of
 * {@code data} is the size of the allocation - four hundred bytes, which is
 * a hundred ELEMENTS, not four hundred characters.  The narrow twin of the
 * same program was measured all along, because there the byte count IS the
 * character count; the wide one was silent, because the tracker recorded
 * the byte count in the NARROW table and nothing ever turned it into an
 * element count.</p>
 *
 * <p>The place where the element size is known is the CAST - the allocation
 * has no type, and the cast is what gives the buffer its element type.  So
 * the tracker reads the byte count there and records the element count in
 * the wide table - the same table the wide {@code wmemset} counts go into,
 * because it is the same question: how many wide characters can this buffer
 * hold.</p>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c119-r426-wide-allocated-buffer} - the length of the copy is
 *       the length of a WIDE buffer that was ALLOCATED, and nothing else
 *       says how long that buffer is.</li>
 *   <li>{@code c119-r426-wide-fill-here} - the control: the same allocation,
 *       but the fill is in this very function, so the length is EXACT.  The
 *       cell pins that the exact length wins over the capacity - a
 *       capacity that overwrote it would report a program that fits.</li>
 * </ul>
 *
 * <p>In each cell the quiet half is the TWIN of the report half: the same
 * code, and the one thing that differs is how many characters the source
 * holds.</p>
 */
public final class R426MatrixCases {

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

    private R426MatrixCases() { }

    /** The declarations the cells share. */
    private static final String DECL =
            "extern void *alloca(unsigned long n);\n"
          + "extern wchar_t *wcsncat(wchar_t *d, const wchar_t *s, unsigned long n);\n"
          + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
          + "extern unsigned long wcslen(const wchar_t *s);\n";

    /** The cells of the round. */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the length of the copy is the length of a WIDE buffer that was
        //    ALLOCATED.  The allocation hands out four hundred BYTES, and
        //    the wide length is measured in ELEMENTS - so the tracker has
        //    to divide, and the element size is what the CAST says.
        out.add(cell("c119-r426-wide-allocated-buffer", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r426wideallocatedbuffer.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n"},
                },
                "r426_apply",
                new String[][] {
                    {"r426wideallocatedbufferquiet.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(40 * sizeof(wchar_t));\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n"},
                },
                1, 0));

        // ── the control: the allocation is the same, but the FILL is in
        //    this very function, so the length is exact.  The cell pins
        //    that the exact length wins over the capacity - a capacity
        //    that overwrote it would report a program that fits.
        out.add(cell("c119-r426-wide-fill-here", "CWE-119",
                OutOfBoundsChecker.class,
                new String[][] {
                    {"r426widefillhere.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 99);\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
                        + "}\n"},
                },
                "r426_apply",
                new String[][] {
                    {"r426widefillherequiet.c",
                        DECL
                        + "void r426_apply(void) {\n"
                        + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                        + "  wmemset(data, L'A', 49);\n"
                        + "  wchar_t dest[50] = L\"\";\n"
                        + "  wcsncat(dest, data, wcslen(data));\n"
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
