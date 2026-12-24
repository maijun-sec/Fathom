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
 * R396: the capability matrix, eighty-second edition - the call that USES
 * its argument.
 *
 * <p>The engine knows that {@code strcpy(p, ...)} dereferences its first
 * argument: there is a catalogue of the library calls that dereference
 * which of their arguments, and a call into that catalogue with a
 * possibly-null pointer is a defect.</p>
 *
 * <p>The catalogue had no entry for the stream closers, so a program that
 * opens a file and closes the stream without checking the result was
 * silent - and the whole Juliet CWE-690 family of the file streams
 * (96 buckets) was silent with it.</p>
 *
 * <pre>
 *   void f(void)   { void *s = 0;
 *                    s = fopen("file.txt", "r");
 *                    fclose(s); }      // ← the call USES the stream
 * </pre>
 *
 * <p>Two cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r396-stream-close} - the shape above.  Its quiet half
 *       is the TWIN: the same code with the null check that a correct
 *       program has, and the guard silences the call.</li>
 *   <li>{@code c476-r396-handle-close} - the other half of the boundary.
 *       Its quiet half closes the same pointer with the HANDLE closer -
 *       and a handle closer does not dereference what it is given, it
 *       validates it: {@code CloseHandle(NULL)} fails, it does not
 *       crash.  The cell pins that the catalogue is not "every closer".</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with one thing changed - the guard, or the closer.</p>
 */
public final class R396MatrixCases {

    /**
     * One shape of the round.
     *
     * @param id             the cell's name
     * @param reportFiles    the translation units of the reporting shape
     * @param reportCount    how many findings the reporting shape has
     * @param reportFunction the function the finding has to sit on
     * @param quietFiles     the translation units of the quiet shape
     * @param quietCount     how many findings the quiet shape has
     */
    private record Cell(String id, String[][] reportFiles, int reportCount,
                        String reportFunction,
                        String[][] quietFiles, int quietCount) { }

    private R396MatrixCases() { }

    /** The function the cells' finding has to sit on. */
    private static final String FN = "r396_stream";

    /** The declarations every case shares. */
    private static final String HEAD =
            "extern void *fopen(const char *path, const char *mode);\n"
            + "extern int fclose(void *stream);\n"
            + "extern int CloseHandle(void *handle);\n";

    /**
     * The reporting shape: the stream is closed without a check.
     *
     * @param name the name of the function
     */
    private static String uncheckedClose(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void *stream = 0;\n");
        sb.append("    stream = fopen(\"file.txt\", \"r\");\n");
        sb.append("    fclose(stream);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The quiet twin of the reporting shape: the same code with the null
     * check a correct program has.
     *
     * @param name the name of the function
     */
    private static String checkedClose(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void *stream = 0;\n");
        sb.append("    stream = fopen(\"file.txt\", \"r\");\n");
        sb.append("    if (stream != 0)\n");
        sb.append("    {\n");
        sb.append("        fclose(stream);\n");
        sb.append("    }\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The other quiet twin: the same pointer, closed with the HANDLE
     * closer.  A handle closer validates the handle it is given, so this
     * is not a dereference.
     *
     * @param name the name of the function
     */
    private static String handleClose(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void *handle = 0;\n");
        sb.append("    CloseHandle(handle);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape the round is about: the call that USES the
        // pointer, without a check.
        out.add(new Cell("c476-r396-stream-close",
                new String[][] {
                    { "r396_stream.c", uncheckedClose(FN) },
                }, 1, FN,
                new String[][] {
                    { "r396_stream_guarded.c", checkedClose(FN) },
                }, 0));

        // ── the other side of the boundary: the HANDLE closer does not
        // dereference what it is given.
        out.add(new Cell("c476-r396-handle-close",
                new String[][] {
                    { "r396_stream.c", uncheckedClose(FN) },
                }, 1, FN,
                new String[][] {
                    { "r396_handle.c", handleClose(FN) },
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
                    "CWE-476", NullPtrDereferenceChecker.class)
                    .expect(c.reportCount())
                    .function(c.reportFunction());
            for (String[] f : c.reportFiles()) {
                report.file(f[0], f[1]);
            }
            out.add(report.build());

            MiniCase.Builder quiet = MiniCase.builder(c.id() + "-quiet",
                    "CWE-476", NullPtrDereferenceChecker.class)
                    .expect(c.quietCount());
            for (String[] f : c.quietFiles()) {
                quiet.file(f[0], f[1]);
            }
            out.add(quiet.build());
        }
        return out;
    }
}
