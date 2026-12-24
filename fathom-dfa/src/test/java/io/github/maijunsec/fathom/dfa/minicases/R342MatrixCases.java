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
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker;

/**
 * R342: the capability matrix, twenty-ninth edition - a file resource
 * has two kinds, and they are closed by different functions.
 *
 * <p>CWE-404 is "release the resource the wrong way".  The engine knew
 * that a file resource is a file resource and that a file closer is a
 * file closer, but both carried ONE family - so handing a POSIX
 * descriptor to {@code fclose()} (or a C stream to {@code close()})
 * looked like a matching pair, and the whole shape was silent.  The
 * Juliet {@code open_fclose} / {@code fopen_w32_close} /
 * {@code freopen_w32_close} families are exactly that shape.</p>
 *
 * <p>The kinds are now separate:</p>
 *
 * <ul>
 *   <li>a <em>descriptor</em> (an {@code int}) - {@code open()} and
 *       {@code close()};</li>
 *   <li>a <em>stream</em> (a {@code FILE *}) - {@code fopen()} and
 *       {@code fclose()};</li>
 *   <li>a <em>handle</em> (a Win32 {@code HANDLE}) -
 *       {@code CreateFile()} and {@code CloseHandle()}.</li>
 * </ul>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c404-r342-descriptor-closed-with-stream-close} - a
 *       descriptor given to the stream closer;</li>
 *   <li>{@code c404-r342-stream-closed-with-descriptor-close} - the
 *       mirror: a stream given to the descriptor closer;</li>
 *   <li>{@code c404-r342-handle-closed-with-descriptor-close} - a
 *       Windows handle given to the descriptor closer.  This cell is
 *       the guard for the matcher: {@code creat} is a prefix of
 *       {@code CreateFile} and {@code open} is a prefix of
 *       {@code OpenSCManagerA}, so a prefix match turned the handles
 *       into descriptors and the quiet half of this cell went
 *       red.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same
 * code, with the mismatched closer replaced by the right one.</p>
 */
public final class R342MatrixCases {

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

    private R342MatrixCases() { }

    /** The declarations the descriptor cells share. */
    private static final String FD_DECL =
            "extern int open(const char *path, int flags);\n"
            + "extern int close(int fd);\n"
            + "extern int fclose(void *stream);\n";

    /** The declarations the stream cells share. */
    private static final String STREAM_DECL =
            "extern void *fopen(const char *path, const char *mode);\n"
            + "extern int close(int fd);\n"
            + "extern int fclose(void *stream);\n";

    /** The declarations the handle cells share. */
    private static final String HANDLE_DECL =
            "extern void *CreateFileA(const char *name);\n"
            + "extern int close(int fd);\n"
            + "extern int CloseHandle(void *handle);\n";

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // A descriptor given to the stream closer.  The quiet twin
        // closes the same descriptor with the descriptor closer.
        out.add(cell("c404-r342-descriptor-closed-with-stream-close", "CWE-404",
                MemoryLeakChecker.class,
                unit("mini.c",
                FD_DECL
                + "void f(void) {\n"
                + "  int fd = open(\"data.txt\", 0);\n"
                + "  if (fd >= 0) {\n"
                + "    fclose((void *)fd);\n"
                + "  }\n"
                + "}\n"),
                "f",
                unit("mini.c",
                FD_DECL
                + "void f(void) {\n"
                + "  int fd = open(\"data.txt\", 0);\n"
                + "  if (fd >= 0) {\n"
                + "    close(fd);\n"
                + "  }\n"
                + "}\n"),
                3, 0));

        // The mirror: a stream given to the descriptor closer.  The
        // quiet twin closes the same stream with the stream closer.
        out.add(cell("c404-r342-stream-closed-with-descriptor-close", "CWE-404",
                MemoryLeakChecker.class,
                unit("mini.c",
                STREAM_DECL
                + "void f(void) {\n"
                + "  void *stream = fopen(\"data.txt\", \"r\");\n"
                + "  if (stream != 0) {\n"
                + "    close((int)stream);\n"
                + "  }\n"
                + "}\n"),
                "f",
                unit("mini.c",
                STREAM_DECL
                + "void f(void) {\n"
                + "  void *stream = fopen(\"data.txt\", \"r\");\n"
                + "  if (stream != 0) {\n"
                + "    fclose(stream);\n"
                + "  }\n"
                + "}\n"),
                3, 0));

        // A Windows handle given to the descriptor closer.  The quiet
        // twin closes the same handle with the handle closer - and
        // that half is the guard for the matcher.
        out.add(cell("c404-r342-handle-closed-with-descriptor-close", "CWE-404",
                MemoryLeakChecker.class,
                unit("mini.c",
                HANDLE_DECL
                + "void f(void) {\n"
                + "  void *handle = CreateFileA(\"data.txt\");\n"
                + "  if (handle != 0) {\n"
                + "    close((int)handle);\n"
                + "  }\n"
                + "}\n"),
                "f",
                unit("mini.c",
                HANDLE_DECL
                + "void f(void) {\n"
                + "  void *handle = CreateFileA(\"data.txt\");\n"
                + "  if (handle != 0) {\n"
                + "    CloseHandle(handle);\n"
                + "  }\n"
                + "}\n"),
                3, 0));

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
