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
 * R278: where the path lands - the array itself, the root that follows the
 * object, and a relative path of more than one step.
 *
 * <p>Three shapes were closed this round, and all three are about the
 * <em>root</em> of a path rather than about whether there is a taint:</p>
 *
 * <ul>
 *   <li>the <b>caller passes the array itself</b> - an array decays to a
 *       pointer to its first element, so the relative path the callee
 *       computes applies to the argument's own storage;</li>
 *   <li>the <b>root follows the object</b> - a variable that holds a copy
 *       of another variable's address names the same object, so the
 *       element of {@code ap[0]} and the element of {@code arr[0]} are one
 *       location when {@code ap} was copied from {@code arr}.  This is the
 *       shape of Plumb's {@code AccessPathBuilder}: the root of a path
 *       names the object, not the variable that holds its address;</li>
 *   <li>the <b>relative path of more than one step</b> - the first step
 *       moves along the storage the address names and the steps after it
 *       are levels of their own.</li>
 * </ul>
 *
 * <p>The gauges are the point.  The other element of the same array, the
 * other row of the same two-dimensional array, the element the address
 * names and the row the address names all have to stay clean, and they
 * are pinned here so that a rule that spreads too far says so.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R278PathRootMiniCases {

    private R278PathRootMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The message every reported case carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the caller passes the array itself ─────────────────────
        // The array decays to a pointer to its first element, so the
        // element the callee writes is an element of the array the
        // caller passed.
        out.add(MiniCase.builder("c78-r278-callee-receives-array-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void put(char **slot, char *v) { slot[0] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); put(arr, buf); system(arr[0]); }\n")
                .build());

        // The other element of the same array stays clean.
        out.add(MiniCase.builder("c78-r278-callee-receives-array-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void put(char **slot, char *v) { slot[0] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); put(arr, buf); arr[1] = \"x\"; "
                        + "system(arr[1]); }\n")
                .build());

        // The callee writes one element on: the write lands on the second
        // element of the array the caller passed.
        out.add(MiniCase.builder("c78-r278-callee-receives-array-relative-path-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char **slot, char *v) { slot[1] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(arr, buf); system(arr[1]); }\n")
                .build());

        // The element the write did not land on stays clean.
        out.add(MiniCase.builder(
                        "c78-r278-callee-receives-array-relative-path-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char **slot, char *v) { slot[1] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(arr, buf); system(arr[0]); }\n")
                .build());

        // The callee is in another file.
        out.add(MiniCase.builder("c78-r278-xtu-callee-receives-array-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); put(arr, buf); system(arr[0]); }\n")
                .file("filler.c",
                        "static void put(char **slot, char *v) { slot[0] = v; }\n")
                .build());

        // ── D: the root follows the object ────────────────────────────
        // The alias and the array name one element, so the write through
        // the alias is seen by the read through the array.
        out.add(MiniCase.builder("c78-r278-alias-writes-element-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; char *p = arr; "
                        + "read(0, buf, 64); p[0] = buf; system(arr[0]); }\n")
                .build());

        // The other element of the same array stays clean.
        out.add(MiniCase.builder("c78-r278-alias-writes-element-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; char *p = arr; "
                        + "read(0, buf, 64); p[0] = buf; system(arr[1]); }\n")
                .build());

        // The read through the alias sees the same element.
        out.add(MiniCase.builder("c78-r278-alias-reads-element-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; char *p = arr; "
                        + "read(0, buf, 64); p[0] = buf; system(p[0]); }\n")
                .build());

        // The alias of an alias is still the same object.
        out.add(MiniCase.builder("c78-r278-alias-chain-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "char **p = arr; char **q = p; "
                        + "read(0, buf, 64); q[0] = buf; system(arr[0]); }\n")
                .build());

        // The alias of a plain buffer is the buffer.
        out.add(MiniCase.builder("c78-r278-alias-of-buffer-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *p = buf; "
                        + "read(0, buf, 64); p[0] = 'x'; system(buf[0]); }\n")
                .build());

        // ── C: the relative path of more than one step ─────────────────
        // The callee writes two levels down; the caller's address names
        // the first row, so the write lands on the second element of the
        // second row.
        out.add(MiniCase.builder("c78-r278-multi-level-relative-path-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char ***slot, char *v) { slot[1][2] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[0], buf); system(a[1][2]); }\n")
                .build());

        // The caller passes the array itself.
        out.add(MiniCase.builder(
                        "c78-r278-multi-level-relative-path-array-itself-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char ***slot, char *v) { slot[1][2] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(a, buf); system(a[1][2]); }\n")
                .build());

        // The other element of the row the write landed on stays clean.
        out.add(MiniCase.builder(
                        "c78-r278-multi-level-relative-path-other-element-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char ***slot, char *v) { slot[1][2] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[0], buf); system(a[1][1]); }\n")
                .build());

        // The other row stays clean.
        out.add(MiniCase.builder("c78-r278-multi-level-relative-path-other-row-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char ***slot, char *v) { slot[1][2] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[0], buf); system(a[2][2]); }\n")
                .build());

        // The row the address names stays clean: the write moved on.
        out.add(MiniCase.builder(
                        "c78-r278-multi-level-relative-path-named-row-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char ***slot, char *v) { slot[1][2] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[0], buf); system(a[0][2]); }\n")
                .build());

        // The address names the second row, so the write lands on the
        // third one.
        out.add(MiniCase.builder(
                        "c78-r278-multi-level-relative-path-second-row-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char ***slot, char *v) { slot[1][2] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[1], buf); system(a[2][2]); }\n")
                .build());

        // The row the address names stays clean.
        out.add(MiniCase.builder(
                        "c78-r278-multi-level-relative-path-second-row-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char ***slot, char *v) { slot[1][2] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[1], buf); system(a[1][2]); }\n")
                .build());

        // The callee is in another file.
        out.add(MiniCase.builder("c78-r278-xtu-multi-level-relative-path-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[0], buf); system(a[1][2]); }\n")
                .file("setter.c",
                        "static void set(char ***slot, char *v) { slot[1][2] = v; }\n")
                .build());

        // The index of the second level comes from the caller: the callee
        // does not know it, so the call site has to put the caller's value
        // into the path.
        out.add(MiniCase.builder(
                        "c78-r278-multi-level-relative-index-from-caller-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char ***slot, int i, char *v) "
                        + "{ slot[1][i] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[0], 2, buf); system(a[1][2]); }\n")
                .build());

        // The element the write did not land on stays clean.
        out.add(MiniCase.builder(
                        "c78-r278-multi-level-relative-index-from-caller-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char ***slot, int i, char *v) "
                        + "{ slot[1][i] = v; }\n"
                        + "void f(void) { char buf[64]; char **a[3]; "
                        + "read(0, buf, 64); set(&a[0], 1, buf); system(a[1][2]); }\n")
                .build());

        return out;
    }
}
