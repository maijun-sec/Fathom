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

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R290: a tainted value that sits in an array element reaches the sink.
 *
 * <p>The Juliet CWE-78 family has a variant shape the other families do
 * not have: the command line is assembled in an {@code argv} array, so the
 * tainted value is not the sink argument but an <em>element</em> of it.
 * The Windows variants ({@code execv}, {@code execvp},
 * {@code spawnlp}, {@code spawnv}, {@code spawnvp}) all use it.</p>
 *
 * <p>Two things were missing for that shape, and both had to be fixed
 * before the shape reported anything:</p>
 *
 * <ul>
 *   <li>the array store never reached the element taint table - the
 *       propagation only knew the GEP form of a store, so
 *       {@code args[2] = data} was invisible;</li>
 *   <li>the function-level gate asks whether a source can reach the
 *       sink argument, and for an array argument the reachability walk
 *       does not connect - so the whole function was skipped before any
 *       sink was even looked at.</li>
 * </ul>
 *
 * <p>The cross-file case is the one the corpus uses: the source sits in
 * another translation unit and only its return value carries the taint
 * into the caller.</p>
 */
public final class R290ArgvArraySinkCases {

    private R290ArgvArraySinkCases() {}

    /** The source helper, in the unit that reads into the buffer. */
    private static final String SOURCE_UNIT =
            "extern int recv(int s, void *b, unsigned long n, int f);\n"
            + "char *r290_bad_source(char *data) { recv(0, data, 64, 0); return data; }\n";

    /** The caller: it assembles an argv array and hands it to the sink. */
    private static final String CALLER_HEAD =
            "extern char *r290_bad_source(char *data);\n"
            + "extern int execvp(const char *f, char *const a[]);\n";

    /** The message the exec sink carries. */
    private static final String EXEC = "Tainted value flows into execvp";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: the source is in another unit, the argv element is tainted
        out.add(MiniCase.builder("c78-r290-argv-element-xtu-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(EXEC)
                .file("source.c", SOURCE_UNIT)
                .file("caller.c",
                        CALLER_HEAD
                        + "void r290_bad(void) {\n"
                        + "  char buf[64]; char *data = buf;\n"
                        + "  data = r290_bad_source(data);\n"
                        + "  char *args[4];\n"
                        + "  args[0] = \"sh\"; args[1] = \"-c\"; args[2] = data; args[3] = 0;\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- B: the same shape, but the argv element holds a literal
        out.add(MiniCase.builder("c78-r290-argv-element-literal-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .file("source.c", SOURCE_UNIT)
                .file("caller.c",
                        CALLER_HEAD
                        + "void r290_bad(void) {\n"
                        + "  char buf[64]; char *data = buf;\n"
                        + "  data = r290_bad_source(data);\n"
                        + "  char *args[4];\n"
                        + "  args[0] = \"sh\"; args[1] = \"-c\"; args[2] = \"ls\"; args[3] = 0;\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- C: the source is in the same unit - the shape that already worked
        out.add(MiniCase.builder("c78-r290-argv-element-local-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(EXEC)
                .file("caller.c",
                        "extern int recv(int s, void *b, unsigned long n, int f);\n"
                        + "extern int execvp(const char *f, char *const a[]);\n"
                        + "void r290_bad(void) {\n"
                        + "  char buf[64]; char *data = buf;\n"
                        + "  recv(0, buf, 64, 0);\n"
                        + "  char *args[4];\n"
                        + "  args[0] = \"sh\"; args[1] = \"-c\"; args[2] = data; args[3] = 0;\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        return out;
    }
}
