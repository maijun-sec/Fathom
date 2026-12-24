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

import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;

/**
 * R300: the sink reads an element of an array the callee filled, and the
 * element holds a value that came from the caller's parameter.
 *
 * <p>The Juliet CWE-78 w32 families assemble the command line in an
 * {@code argv} array, so the value that reaches the sink is not the sink
 * argument but an <em>element</em> of it.  Two things have to line up for
 * that shape to report anything:</p>
 *
 * <ul>
 *   <li>the callee has to say <em>where inside its parameter</em> the value
 *       that reaches the sink sits - the caller knows the taint is at
 *       {@code *param} (it handed over the address of a tainted pointer) or
 *       at one element of the array the parameter points at (it filled that
 *       element), and a summary that says only "the parameter's own value
 *       reaches the sink" names a place the caller's taint never
 *       reaches;</li>
 *   <li>the two sides have to name the <em>same</em> place - the caller's
 *       element 3 is not the callee's element 2, and a view that only knew
 *       "this array holds a dirty pointer" would report the mismatch.</li>
 * </ul>
 *
 * <p>What these cases pin down:</p>
 *
 * <ul>
 *   <li><b>cross-procedure</b> - the source and the sink are in different
 *       functions, and in most of the cases in different translation units
 *       as well;</li>
 *   <li><b>points-to</b> - the value that crosses the call boundary is a
 *       pointer, and the callee dereferences it;</li>
 *   <li><b>domain sensitivity</b> - two callers of the same helper, one
 *       that hands over a dirty pointer and one that hands over a clean
 *       one: only the first call site reports.</li>
 * </ul>
 */
public final class R300ArgvElementExposureCases {

    private R300ArgvElementExposureCases() {}

    /** The source: it reads attacker data into the buffer it is given. */
    private static final String RECV =
            "extern int recv(int s, void *b, unsigned long n, int f);\n";

    /** The sink: it runs a command. */
    private static final String EXEC =
            "extern int execvp(const char *f, char *const a[]);\n";

    /** The message the exec sink carries. */
    private static final String EXEC_MSG = "Tainted value flows into execvp";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // -- A: the caller hands the ADDRESS of a tainted pointer to a
        //    helper in another unit; the helper dereferences it, puts
        //    the value into an argv array and runs the command.
        out.add(MiniCase.builder(
                        "c78-r300-argv-element-address-xtu-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(EXEC_MSG)
                .file("caller.c",
                        RECV
                        + "extern void r300_sink(char **p);\n"
                        + "void r300_bad(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  recv(0, data, 64, 0);\n"
                        + "  r300_sink(&data);\n"
                        + "}\n")
                .file("sink.c",
                        EXEC
                        + "void r300_sink(char **p) {\n"
                        + "  char *data = *p;\n"
                        + "  char *args[] = {\"sh\", \"-c\", data, 0};\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- B: the same helper, but the caller has no source.  The
        //    pointer is clean, so the call site must stay silent.
        out.add(MiniCase.builder(
                        "c78-r300-argv-element-address-xtu-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .file("caller.c",
                        "extern void r300_sink(char **p);\n"
                        + "void r300_good(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  r300_sink(&data);\n"
                        + "}\n")
                .file("sink.c",
                        EXEC
                        + "void r300_sink(char **p) {\n"
                        + "  char *data = *p;\n"
                        + "  char *args[] = {\"sh\", \"-c\", data, 0};\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- C: the caller hands over an ARRAY and fills one element of
        //    it; the helper reads that element and puts it into its own
        //    argv array.
        out.add(MiniCase.builder(
                        "c78-r300-argv-element-array-xtu-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(EXEC_MSG)
                .file("caller.c",
                        RECV
                        + "extern void r300_sink(char *a[]);\n"
                        + "void r300_bad(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  recv(0, data, 64, 0);\n"
                        + "  char *args[4];\n"
                        + "  args[0] = \"sh\"; args[1] = \"-c\"; args[2] = data; args[3] = 0;\n"
                        + "  r300_sink(args);\n"
                        + "}\n")
                .file("sink.c",
                        EXEC
                        + "void r300_sink(char *a[]) {\n"
                        + "  char *data = a[2];\n"
                        + "  char *args[] = {\"sh\", \"-c\", data, 0};\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- D: the same, but the caller fills a DIFFERENT element than
        //    the one the helper reads.  Element 3 is dirty and element 2
        //    is clean: a view that only knew "this array holds a dirty
        //    pointer" would report the mismatch.
        out.add(MiniCase.builder(
                        "c78-r300-argv-element-other-index-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .file("caller.c",
                        RECV
                        + "extern void r300_sink(char *a[]);\n"
                        + "void r300_bad(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  recv(0, data, 64, 0);\n"
                        + "  char *args[4];\n"
                        + "  args[0] = \"sh\"; args[1] = \"-c\"; args[2] = \"ls\"; args[3] = data;\n"
                        + "  r300_sink(args);\n"
                        + "}\n")
                .file("sink.c",
                        EXEC
                        + "void r300_sink(char *a[]) {\n"
                        + "  char *data = a[2];\n"
                        + "  char *args[] = {\"sh\", \"-c\", data, 0};\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- E: the helper puts a LITERAL into the argv element, so the
        //    dirty value the caller handed over never reaches the
        //    command line.
        out.add(MiniCase.builder(
                        "c78-r300-argv-element-literal-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .file("caller.c",
                        RECV
                        + "extern void r300_sink(char **p);\n"
                        + "void r300_bad(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  recv(0, data, 64, 0);\n"
                        + "  r300_sink(&data);\n"
                        + "}\n")
                .file("sink.c",
                        EXEC
                        + "void r300_sink(char **p) {\n"
                        + "  char *data = *p;\n"
                        + "  char *args[] = {\"sh\", \"-c\", \"ls\", 0};\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- F: two callers of the same helper, one dirty and one clean.
        //    The helper's summary is the same for both, so the verdict
        //    has to be decided at the call site.
        out.add(MiniCase.builder(
                        "c78-r300-argv-element-two-callers-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(EXEC_MSG)
                .file("caller.c",
                        RECV
                        + "extern void r300_sink(char **p);\n"
                        + "void r300_bad(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  recv(0, data, 64, 0);\n"
                        + "  r300_sink(&data);\n"
                        + "}\n"
                        + "void r300_good(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  r300_sink(&data);\n"
                        + "}\n")
                .file("sink.c",
                        EXEC
                        + "void r300_sink(char **p) {\n"
                        + "  char *data = *p;\n"
                        + "  char *args[] = {\"sh\", \"-c\", data, 0};\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n")
                .build());

        // -- G: the helper lives in the same unit as its caller - the
        //    cross-procedure shape without the file boundary.
        out.add(MiniCase.builder(
                        "c78-r300-argv-element-same-unit-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(EXEC_MSG)
                .file("one.c",
                        RECV + EXEC
                        + "void r300_sink(char **p) {\n"
                        + "  char *data = *p;\n"
                        + "  char *args[] = {\"sh\", \"-c\", data, 0};\n"
                        + "  execvp(\"sh\", args);\n"
                        + "}\n"
                        + "void r300_bad(void) {\n"
                        + "  char buf[64] = \"seed\";\n"
                        + "  char *data = buf;\n"
                        + "  recv(0, data, 64, 0);\n"
                        + "  r300_sink(&data);\n"
                        + "}\n")
                .build());

        return out;
    }
}
