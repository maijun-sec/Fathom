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
 * R280: the taint that travels through a parameter, one place inside it.
 *
 * <p>The cross-function summary used to say only <em>which</em> parameter
 * of the callee reaches the sink.  A value that reaches the sink
 * <em>through</em> the parameter - one element of an array the parameter
 * points at, or the value the parameter points at - was not recognised
 * at all, so the summary held no entry for it and the caller's chain had
 * nothing to meet.  The taint crossed into the callee and stopped
 * there.</p>
 *
 * <p>That is the shape the Juliet "63" / "64" / "66" flow variants use,
 * and they are the largest group of misses in the CWE-78 corpus.  The
 * summary now carries the path inside the parameter, so the two sides
 * of the call can name the same place: the caller says "element 2 of
 * the array is tainted", the callee says "element 2 of the parameter
 * reaches the sink", and the two meet.</p>
 *
 * <p>The gauges are the point.  A tainted element 3 says nothing about
 * element 2, a literal says nothing at all, and the good half of a
 * Juliet family has to stay clean - so each of those is pinned here as
 * well, and a rule that spreads too far says so.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R280ParamPathMiniCases {

    private R280ParamPathMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The message every reported case carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the element of an array ────────────────────────────────
        // The caller fills one element of the array, the callee reads
        // that element and feeds it to the sink.
        out.add(MiniCase.builder("c78-r280-element-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void put(char **slot) { char *v = slot[2]; "
                        + "system(v); }\n"
                        + "void f(void) { char buf[64]; char *arr[5]; "
                        + "read(0, buf, 64); arr[2] = buf; put(arr); }\n")
                .build());

        // The same shape across a file boundary: the caller in one unit,
        // the sink in another.
        out.add(MiniCase.builder("c78-r280-element-xtu-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("caller.c",
                        HEAD
                        + "void f(void) { char buf[64]; char *arr[5]; "
                        + "read(0, buf, 64); arr[2] = buf; put(arr); }\n")
                .file("sink.c",
                        HEAD
                        + "static void put(char **slot) { char *v = slot[2]; "
                        + "system(v); }\n")
                .build());

        // The gauge of the index: the caller fills element 3, the callee
        // reads element 2.  Two elements of one array are two places.
        out.add(MiniCase.builder("c78-r280-element-other-index-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void put(char **slot) { char *v = slot[2]; "
                        + "system(v); }\n"
                        + "void f(void) { char buf[64]; char *arr[5]; "
                        + "read(0, buf, 64); arr[3] = buf; put(arr); }\n")
                .build());

        // The element holds a literal: a literal holds nothing a source
        // put there.
        out.add(MiniCase.builder("c78-r280-element-literal-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void put(char **slot) { char *v = slot[2]; "
                        + "system(v); }\n"
                        + "void f(void) { char *arr[5]; arr[2] = \"ls\"; "
                        + "put(arr); }\n")
                .build());

        // Nobody writes the element: it holds nothing.
        out.add(MiniCase.builder("c78-r280-element-unwritten-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void put(char **slot) { char *v = slot[2]; "
                        + "system(v); }\n"
                        + "void f(void) { char *arr[5]; put(arr); }\n")
                .build());

        // The caller hands the element itself over, and the callee reads
        // through the pointer it received.
        out.add(MiniCase.builder("c78-r280-element-arg-deref-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void put(char *slot) { system(*slot); }\n"
                        + "void f(void) { char buf[64]; char *arr[5]; "
                        + "read(0, buf, 64); arr[2] = buf; put(arr[2]); }\n")
                .build());

        // ── B: the address of a pointer ──────────────────────────────
        // The caller hands over the ADDRESS of its pointer, and the
        // callee reads the pointer through it.
        out.add(MiniCase.builder("c78-r280-address-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void put(char **p) { char *v = *p; system(v); }\n"
                        + "void f(void) { char buf[64]; char *d = buf; "
                        + "read(0, buf, 64); put(&d); }\n")
                .build());

        // The same shape across a file boundary.
        out.add(MiniCase.builder("c78-r280-address-xtu-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("caller.c",
                        HEAD
                        + "void f(void) { char buf[64]; char *d = buf; "
                        + "read(0, buf, 64); put(&d); }\n")
                .file("sink.c",
                        HEAD
                        + "static void put(char **p) { char *v = *p; system(v); }\n")
                .build());

        // The gauge: the address of a pointer nobody tainted.
        out.add(MiniCase.builder("c78-r280-address-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void put(char **p) { char *v = *p; system(v); }\n"
                        + "void f(void) { char buf[64]; char *d = buf; "
                        + "put(&d); }\n")
                .build());

        // ── C: the address, through a void pointer ───────────────────
        // The same shape, with the address cast on the way in.
        out.add(MiniCase.builder("c78-r280-voidptr-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void put(void *p) { char **q = (char **)p; "
                        + "char *v = (*q); system(v); }\n"
                        + "void f(void) { char buf[64]; char *d = buf; "
                        + "read(0, buf, 64); put(&d); }\n")
                .build());

        // The same shape across a file boundary.
        out.add(MiniCase.builder("c78-r280-voidptr-xtu-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("caller.c",
                        HEAD
                        + "void f(void) { char buf[64]; char *d = buf; "
                        + "read(0, buf, 64); put(&d); }\n")
                .file("sink.c",
                        HEAD
                        + "static void put(void *p) { char **q = (char **)p; "
                        + "char *v = (*q); system(v); }\n")
                .build());

        // ── D: the Juliet CWE-78 _66 shape ───────────────────────────
        // The bad half of the family: the caller fills the element and
        // the sink function reads it.
        out.add(MiniCase.builder("c78-r280-element-juliet66-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void badSink(char *dataArray[]) { "
                        + "char *data = dataArray[2]; system(data); }\n"
                        + "void bad(void) { char *data; "
                        + "char dataBuffer[100] = \"ls \"; data = dataBuffer; "
                        + "read(0, data, 64); char *dataArray[5]; "
                        + "dataArray[2] = data; badSink(dataArray); }\n")
                .build());

        // The good half of the family: the element holds a fixed string,
        // so the sink is not a finding.
        out.add(MiniCase.builder("c78-r280-element-juliet66-good-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void goodG2BSink(char *dataArray[]) { "
                        + "char *data = dataArray[2]; system(data); }\n"
                        + "void goodG2B(void) { char *data; "
                        + "char dataBuffer[100] = \"ls \"; data = dataBuffer; "
                        + "char *dataArray[5]; dataArray[2] = data; "
                        + "goodG2BSink(dataArray); }\n")
                .build());

        return out;
    }
}
