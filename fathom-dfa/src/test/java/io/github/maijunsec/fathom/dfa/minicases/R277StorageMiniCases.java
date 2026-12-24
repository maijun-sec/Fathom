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
 * R277: the storage the taint lives in - the chain, the parameter write,
 * the returned aggregate and the relative path.
 *
 * <p>Four shapes were closed this round, and each of them is about
 * <em>where</em> the taint is rather than whether there is one:</p>
 *
 * <ul>
 *   <li>the <b>exposure chain has no pass-through</b> - a helper that
 *       forwards a function pointer is not a sink itself, so the chain
 *       of exposures stopped at it;</li>
 *   <li>the <b>callee writes through its parameter</b> - the write landed
 *       in the callee's own world, so the caller's array element, struct
 *       field or buffer never saw the taint;</li>
 *   <li>the <b>return summary carries value-level taint only</b> - a
 *       struct that comes back from a callee lost the field that was
 *       written;</li>
 *   <li>the <b>path the callee computes</b> - a write at
 *       {@code slot[1]} is relative to the pointee of the parameter, and
 *       the caller has to re-root it onto its own storage.</li>
 * </ul>
 *
 * <p>The gauges are the point.  The other element of the same array, the
 * other field of the same struct, another row of the same
 * two-dimensional array, the clean call of the same helper and the local
 * of the same name in another file all have to stay clean, and they are
 * pinned here so that a rule that spreads too far says so.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class R277StorageMiniCases {

    private R277StorageMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The message every reported case carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── A: the exposure chain has a pass-through ──────────────────
        // The outer helper forwards the function pointer to the inner
        // one.  Neither of them reaches a sink on its own, so the chain
        // of exposures used to stop at the inner helper.
        out.add(MiniCase.builder("c78-r277-funcptr-two-helpers-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void inner(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "static void outer(void (*fp)(char *), char *v) { inner(fp, v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); outer(fp, buf); }\n")
                .build());

        // The clean call of the same helper stays quiet.
        out.add(MiniCase.builder("c78-r277-funcptr-two-helpers-clean-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void inner(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "static void outer(void (*fp)(char *), char *v) { inner(fp, v); }\n"
                        + "void f(void) { char clean[64]; void (*fp)(char *) = run; "
                        + "outer(fp, clean); }\n")
                .build());

        // Two callers of the same helper, one of them tainted.
        out.add(MiniCase.builder("c78-r277-funcptr-two-callers-one-tainted-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void inner(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "static void outer(void (*fp)(char *), char *v) { inner(fp, v); }\n"
                        + "void f(void) { char buf[64]; char clean[64]; "
                        + "void (*fp)(char *) = run; read(0, buf, 64); "
                        + "outer(fp, buf); outer(fp, clean); }\n")
                .build());

        // Three helpers in a row.
        out.add(MiniCase.builder("c78-r277-funcptr-three-helpers-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void h3(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "static void h2(void (*fp)(char *), char *v) { h3(fp, v); }\n"
                        + "static void h1(void (*fp)(char *), char *v) { h2(fp, v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); h1(fp, buf); }\n")
                .build());

        // A helper that forwards the pointer and a helper that forwards
        // the value.
        out.add(MiniCase.builder("c78-r277-funcptr-helper-and-plain-helper-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void inner(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "static void outer(void (*fp)(char *), char *v) { inner(fp, v); }\n"
                        + "static void top(void (*fp)(char *), char *v) { outer(fp, v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); top(fp, buf); }\n")
                .build());

        // ── B: the callee writes through its parameter ─────────────────
        // The callee fills the element the caller named.
        out.add(MiniCase.builder("c78-r277-callee-writes-array-element-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void fill(char **slot, char *v) { *slot = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); fill(&arr[0], buf); system(arr[0]); }\n")
                .build());

        // The other element of the same array stays clean.
        out.add(MiniCase.builder("c78-r277-callee-writes-array-element-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void fill(char **slot, char *v) { *slot = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); fill(&arr[0], buf); arr[1] = \"x\"; "
                        + "system(arr[1]); }\n")
                .build());

        // The callee fills one field of the struct the caller named.
        out.add(MiniCase.builder("c78-r277-callee-writes-struct-member-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "static void fill(struct box *b, char *v) { b->text = v; }\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); fill(&b, buf); system(b.text); }\n")
                .build());

        // The other field of the same struct stays clean.
        out.add(MiniCase.builder("c78-r277-callee-writes-struct-member-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *text; char *other; };\n"
                        + "static void fill(struct box *b, char *v) { b->text = v; }\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); fill(&b, buf); system(b.other); }\n")
                .build());

        // The callee reads a source into the row the caller named.  The
        // source is in the callee, so the caller has no source of its
        // own - the taint has to travel through the parameter.
        out.add(MiniCase.builder("c78-r277-callee-reads-source-into-row-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void load(char *row) { read(0, row, 64); }\n"
                        + "void f(void) { char slot[4][64]; load(slot[1]); "
                        + "system(slot[1]); }\n")
                .build());

        // Another row of the same two-dimensional array stays clean.
        out.add(MiniCase.builder("c78-r277-callee-reads-source-into-row-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void load(char *row) { read(0, row, 64); }\n"
                        + "void f(void) { char slot[4][64]; load(slot[1]); "
                        + "slot[2] = \"x\"; system(slot[2]); }\n")
                .build());

        // The same thing with a plain buffer.
        out.add(MiniCase.builder("c78-r277-callee-reads-source-into-buffer-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void load(char *row) { read(0, row, 64); }\n"
                        + "void f(void) { char buf[64]; load(buf); system(buf); }\n")
                .build());

        // The callee that writes the element is in another file.
        out.add(MiniCase.builder("c78-r277-xtu-callee-writes-element-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); fill(&arr[0], buf); system(arr[0]); }\n")
                .file("filler.c",
                        "static void fill(char **slot, char *v) { *slot = v; }\n")
                .build());

        // The callee that reads the source is in another file.
        out.add(MiniCase.builder("c78-r277-xtu-callee-reads-source-into-row-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        "extern int system(const char *cmd);\n"
                        + "void f(void) { char slot[4][64]; load(slot[1]); "
                        + "system(slot[1]); }\n")
                .file("reader.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "void load(char *row) { read(0, row, 64); }\n")
                .build());

        // ── C: the return summary carries the field taint ─────────────
        out.add(MiniCase.builder("c78-r277-struct-from-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "static struct box mk(char *p) { struct box b; b.text = p; "
                        + "return b; }\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b = mk(buf); system(b.text); }\n")
                .build());

        // The other field of the returned struct stays clean.
        out.add(MiniCase.builder("c78-r277-struct-from-callee-other-field-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *text; char *other; };\n"
                        + "static struct box mk(char *p) { struct box b; b.text = p; "
                        + "return b; }\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b = mk(buf); system(b.other); }\n")
                .build());

        // The struct comes back from a callee in another file.
        out.add(MiniCase.builder("c78-r277-xtu-struct-from-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b = mk(buf); system(b.text); }\n")
                .file("maker.c",
                        "struct box { char *text; };\n"
                        + "struct box mk(char *p) { struct box b; b.text = p; "
                        + "return b; }\n")
                .build());

        // ── D: the path the callee computes ───────────────────────────
        // The callee writes at slot[1], which is one element past the
        // one the caller's address names: the write lands on arr[1].
        out.add(MiniCase.builder("c78-r277-callee-relative-path-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char **slot, char *v) { slot[1] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(&arr[0], buf); system(arr[1]); }\n")
                .build());

        // The element the address names stays clean: the write moved on.
        out.add(MiniCase.builder("c78-r277-callee-relative-path-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char **slot, char *v) { slot[1] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(&arr[0], buf); system(arr[0]); }\n")
                .build());

        // The callee writes at slot[0]: the write stays on the element
        // the address names.
        out.add(MiniCase.builder("c78-r277-callee-relative-path-zero-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char **slot, char *v) { slot[0] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(&arr[0], buf); system(arr[0]); }\n")
                .build());

        // The other element stays clean.
        out.add(MiniCase.builder("c78-r277-callee-relative-path-zero-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char **slot, char *v) { slot[0] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(&arr[0], buf); system(arr[1]); }\n")
                .build());

        // The index comes from the caller: the callee does not know it,
        // so the call site has to put the caller's value into the path.
        out.add(MiniCase.builder("c78-r277-callee-relative-index-from-caller-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void set(char **slot, int i, char *v) { slot[i] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(&arr[0], 1, buf); system(arr[1]); }\n")
                .build());

        // The other element stays clean.
        out.add(MiniCase.builder("c78-r277-callee-relative-index-from-caller-other-quiet",
                        "CWE-78", TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "static void set(char **slot, int i, char *v) { slot[i] = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(&arr[0], 1, buf); system(arr[0]); }\n")
                .build());

        // The callee that computes the path is in another file.
        out.add(MiniCase.builder("c78-r277-xtu-callee-relative-path-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); set(&arr[0], buf); system(arr[1]); }\n")
                .file("setter.c",
                        "static void set(char **slot, char *v) { slot[1] = v; }\n")
                .build());

        // Two files, two locals of the same name: the taint of the first
        // file must not reach the second one.  A shared slot would make
        // this two findings instead of one.
        out.add(MiniCase.builder("c78-r277-two-files-same-local-name-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .file("main.c",
                        HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); arr[0] = buf; system(arr[0]); }\n")
                .file("other.c",
                        "extern int system(const char *cmd);\n"
                        + "void g(void) { char buf[64]; char *arr[4]; "
                        + "system(arr[0]); }\n")
                .build());

        return out;
    }
}
