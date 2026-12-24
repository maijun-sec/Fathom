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
 * R397: the capability matrix, eighty-third edition - the call that may
 * return NULL, and the call that USES the argument.
 *
 * <p>Two facts make a null dereference, and the engine knew only one of
 * them:</p>
 *
 * <ul>
 *   <li>the value is null - the opener {@code fopen} hands back NULL when
 *       it cannot open the file;</li>
 *   <li>the value is used - the closer {@code fclose} takes the pointer
 *       and hands it to the kernel.</li>
 * </ul>
 *
 * <p>R396 added the second fact for the calls the engine can see inside
 * (the catalogue of the calls that use their arguments).  The first fact
 * was only ever true for the HEAP allocators: the family of the calls
 * that may return NULL was the family of the calls that allocate, and
 * {@code fopen} allocates no heap - so its NULL was invisible, and the
 * whole file-stream half of the Juliet CWE-690 family was silent.</p>
 *
 * <p>Three cells carry the round:</p>
 *
 * <ul>
 *   <li>{@code c476-r397-stream-open} - the opener's result reaches a
 *       closer in another function, unchecked.  Its quiet half is the
 *       TWIN: the same code with the null check a correct program has.</li>
 *   <li>{@code c476-r397-stream-funcptr} - the same, but the closer is
 *       reached through a FUNCTION POINTER.  Its quiet half moves the
 *       check INTO the closer: a callee that checks the parameter before
 *       using it is not null-unsafe, so handing it a null is not a
 *       defect.</li>
 *   <li>{@code c476-r397-alloc-twin} - the heap allocator in the same
 *       shape.  The engine has always known that {@code malloc} may
 *       return NULL, and this cell pins that the hole the round closes
 *       was open for the heap allocator too: the closer was a library
 *       call, so the wrapper that hands the pointer over had no summary
 *       and the call site saw no use.</li>
 * </ul>
 *
 * <p>Every quiet half is the TWIN of its reporting half: the same code
 * with one thing changed - where the check is.</p>
 */
public final class R397MatrixCases {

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

    private R397MatrixCases() { }

    /** The function the cells' finding has to sit on. */
    private static final String FN = "r397_stream";

    /** The declarations every case shares. */
    private static final String HEAD =
            "extern void *fopen(const char *path, const char *mode);\n"
            + "extern int fclose(void *stream);\n"
            + "extern void *malloc(unsigned long size);\n";

    /**
     * The closer: a wrapper that hands the stream to the library.
     *
     * @param name the name of the function
     */
    private static String closer(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append("static void ").append(name).append("(void *stream)\n");
        sb.append("{\n");
        sb.append("    fclose(stream);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The guarded closer: the same wrapper, but it checks the stream
     * before it hands it over.  A callee that checks is not null-unsafe.
     *
     * @param name the name of the function
     */
    private static String guardedCloser(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append("static void ").append(name).append("(void *stream)\n");
        sb.append("{\n");
        sb.append("    if (stream != 0)\n");
        sb.append("    {\n");
        sb.append("        fclose(stream);\n");
        sb.append("    }\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The reporting shape: the opener's result reaches the closer, and
     * nobody checks it.
     *
     * @param name the name of the function
     */
    private static String uncheckedOpen(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append(closer("r397_sink"));
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void *stream = fopen(\"file.txt\", \"r\");\n");
        sb.append("    r397_sink(stream);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The quiet twin: the same code with the check in the CALLER.
     *
     * @param name the name of the function
     */
    private static String checkedOpen(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append(closer("r397_sink"));
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void *stream = fopen(\"file.txt\", \"r\");\n");
        sb.append("    if (stream != 0)\n");
        sb.append("    {\n");
        sb.append("        r397_sink(stream);\n");
        sb.append("    }\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The reporting shape of the indirect call: the closer is reached
     * through a function pointer.
     *
     * @param name the name of the function
     */
    private static String uncheckedOpenByPointer(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append(closer("r397_sink"));
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void (*fp)(void *) = r397_sink;\n");
        sb.append("    void *stream = fopen(\"file.txt\", \"r\");\n");
        sb.append("    fp(stream);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The quiet twin of the indirect call: the check is in the CLOSER.
     *
     * @param name the name of the function
     */
    private static String checkedCloserByPointer(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append(guardedCloser("r397_sink"));
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void (*fp)(void *) = r397_sink;\n");
        sb.append("    void *stream = fopen(\"file.txt\", \"r\");\n");
        sb.append("    fp(stream);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The heap allocator in the same shape: the engine has always known
     * that malloc may return NULL.
     *
     * @param name the name of the function
     */
    private static String uncheckedAlloc(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append(closer("r397_sink"));
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void *stream = malloc(16);\n");
        sb.append("    r397_sink(stream);\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The quiet twin of the heap allocator.
     *
     * @param name the name of the function
     */
    private static String checkedAlloc(String name) {
        StringBuilder sb = new StringBuilder(HEAD);
        sb.append(closer("r397_sink"));
        sb.append("void ").append(name).append("(void)\n");
        sb.append("{\n");
        sb.append("    void *stream = malloc(16);\n");
        sb.append("    if (stream != 0)\n");
        sb.append("    {\n");
        sb.append("        r397_sink(stream);\n");
        sb.append("    }\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * The cells of the round.
     */
    public static List<Cell> cells() {
        List<Cell> out = new ArrayList<>();

        // ── the shape the round is about: the opener may return NULL,
        // and the closer is in another function.
        out.add(new Cell("c476-r397-stream-open",
                new String[][] {
                    { "r397_stream.c", uncheckedOpen(FN) },
                }, 1, FN,
                new String[][] {
                    { "r397_stream_guarded.c", checkedOpen(FN) },
                }, 0));

        // ── the indirect call: the same, through a function pointer.
        out.add(new Cell("c476-r397-stream-funcptr",
                new String[][] {
                    { "r397_stream_fp.c", uncheckedOpenByPointer(FN) },
                }, 1, FN,
                new String[][] {
                    { "r397_stream_fp_guarded.c", checkedCloserByPointer(FN) },
                }, 0));

        // ── the heap allocator in the same shape: the hole the round
        // closes was open for malloc too.
        out.add(new Cell("c476-r397-alloc-twin",
                new String[][] {
                    { "r397_alloc.c", uncheckedAlloc(FN) },
                }, 1, FN,
                new String[][] {
                    { "r397_alloc_guarded.c", checkedAlloc(FN) },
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
