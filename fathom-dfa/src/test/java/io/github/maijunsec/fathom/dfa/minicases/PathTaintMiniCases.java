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
 * R275: the taint of a value that lives at a path.
 *
 * <p>Until R275 the taint fact hung on a <em>variable</em>, so a value
 * that lived inside a struct, inside an array element or behind a
 * pointer to a pointer had nowhere to hang.  The four rules this round
 * adds - the aggregate write, the element write, the element read and
 * the address-of assignment - give those values a place.</p>
 *
 * <p>The cases that report are pinned to the number of findings the
 * engine produces.  The cases that stay quiet are pinned too, and they
 * are the ones that say the rules did not go too far: the other field
 * of the same struct, the other element of the same array, and an
 * array element read through a different index are all clean, and the
 * engine has to keep them clean.</p>
 *
 * <p>The gaps that are left are pinned as
 * {@link MiniCase.Verdict#KNOWN_GAP}, and each of them says where the
 * taint is lost: two of them are lost in the front end, which drops
 * the write to a nested field, and the rest are lost when the value
 * crosses a call.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, before and after the change.</p>
 */
public final class PathTaintMiniCases {

    private PathTaintMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n";

    /** The message every reported case carries. */
    private static final String MSG = "Tainted value flows into system";

    /** The cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── inside a struct ─────────────────────────────────────────
        out.add(MiniCase.builder("c78-r275-struct-member-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b.text = buf; system(b.text); }\n")
                .build());

        // The other field of the same struct stays clean: the taint
        // belongs to the field that was written, not to the struct.
        out.add(MiniCase.builder("c78-r275-struct-other-field-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "struct box { char *text; char *other; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b.text = buf; b.other = \"hello\"; "
                        + "system(b.other); }\n")
                .build());

        // The struct sits behind a pointer: the field is written
        // through it and read back through it.
        out.add(MiniCase.builder("c78-r275-struct-behind-pointer-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "struct box *bp = &b; read(0, buf, 64); "
                        + "bp->text = buf; system(bp->text); }\n")
                .build());

        // The field holds a pointer to the tainted buffer, and the
        // sink dereferences it.
        out.add(MiniCase.builder("c78-r275-struct-member-deref-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b.text = buf; system(*b.text); }\n")
                .build());

        // The field is written inside a loop.
        out.add(MiniCase.builder("c78-r275-struct-member-in-a-loop-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; int i; "
                        + "read(0, buf, 64); for (i = 0; i < 2; i++) { "
                        + "b.text = buf; } system(b.text); }\n")
                .build());

        // The field is handed to a helper that sinks it.
        out.add(MiniCase.builder("c78-r275-struct-field-to-helper-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "static void use(char *c) { system(c); }\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b.text = buf; use(b.text); }\n")
                .build());

        // ── inside an array ─────────────────────────────────────────
        out.add(MiniCase.builder("c78-r275-array-element-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); arr[0] = buf; system(arr[0]); }\n")
                .build());

        // The other element of the same array stays clean: the taint
        // belongs to the element that was written, not to the array.
        out.add(MiniCase.builder("c78-r275-array-other-element-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); arr[0] = buf; arr[1] = \"hello\"; "
                        + "system(arr[1]); }\n")
                .build());

        // The array is reached through a pointer to the array.
        out.add(MiniCase.builder("c78-r275-array-element-through-pointer-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "char **ap = arr; read(0, buf, 64); "
                        + "ap[0] = buf; system(ap[0]); }\n")
                .build());

        // The element is read through a second pointer.
        out.add(MiniCase.builder("c78-r275-array-element-second-pointer-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "char **ap = arr; read(0, buf, 64); "
                        + "ap[0] = buf; system(*ap[0]); }\n")
                .build());

        // The index is a variable, and the same variable is read back.
        out.add(MiniCase.builder("c78-r275-array-element-variable-index-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; int i = 0; "
                        + "read(0, buf, 64); arr[i] = buf; system(arr[i]); }\n")
                .build());

        // A different index is a different element.
        out.add(MiniCase.builder("c78-r275-array-other-index-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "int i = 0; int j = 1; read(0, buf, 64); "
                        + "arr[i] = buf; system(arr[j]); }\n")
                .build());

        // The element is written inside a loop.
        out.add(MiniCase.builder("c78-r275-array-element-in-a-loop-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *arr[4]; int i; "
                        + "read(0, buf, 64); for (i = 0; i < 2; i++) { "
                        + "arr[0] = buf; } system(arr[0]); }\n")
                .build());

        // The element is handed to a helper that sinks it.
        out.add(MiniCase.builder("c78-r275-array-element-to-helper-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void use(char *c) { system(c); }\n"
                + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); arr[0] = buf; use(arr[0]); }\n")
                .build());

        // ── behind a pointer to a pointer ───────────────────────────
        out.add(MiniCase.builder("c78-r275-pointer-to-pointer-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *p; char **pp; "
                        + "read(0, buf, 64); p = buf; pp = &p; system(*pp); }\n")
                .build());

        // The slot comes back from a callee.
        out.add(MiniCase.builder("c78-r275-pointer-to-pointer-callee-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static char **slot(void) { static char *p; return &p; }\n"
                        + "void f(void) { char buf[64]; char **pp; read(0, buf, 64); "
                        + "pp = slot(); *pp = buf; system(*pp); }\n")
                .build());

        // ── the gaps that are left ──────────────────────────────────
        // The front end used to drop the write to a nested field: the
        // value that comes out of the aggregate write was never put
        // back, so the read that follows never saw it.  R276 rebuilds
        // the aggregate from the leaf outwards and re-versions the
        // variable the chain starts at.
        out.add(MiniCase.builder("c78-r275-nested-struct-member-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct inner { char *text; };\n"
                        + "struct outer { struct inner in; };\n"
                        + "void f(void) { char buf[64]; struct outer o; "
                        + "read(0, buf, 64); o.in.text = buf; system(o.in.text); }\n")
                .build());

        // The same, for an array of structs: the rebuilt aggregate is
        // stored back into the element.
        out.add(MiniCase.builder("c78-r275-array-of-structs-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box boxes[2]; "
                        + "read(0, buf, 64); boxes[0].text = buf; "
                        + "system(boxes[0].text); }\n")
                .build());

        // The struct comes back from a callee.  R277 gave the return
        // summary the field-level taint.
        out.add(MiniCase.builder("c78-r275-struct-from-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "static struct box mk(char *p) { struct box b; "
                        + "b.text = p; return b; }\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b = mk(buf); system(b.text); }\n")
                .build());

        // A callee writes the field through a pointer.
        out.add(MiniCase.builder("c78-r275-struct-member-from-callee-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "static void fill(struct box *b, char *v) { b->text = v; }\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); fill(&b, buf); system(b.text); }\n")
                .build());

        // A callee writes the element.
        out.add(MiniCase.builder("c78-r275-array-element-from-callee-report",
                        "CWE-78", TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void fill(char **slot, char *v) { *slot = v; }\n"
                        + "void f(void) { char buf[64]; char *arr[4]; "
                        + "read(0, buf, 64); fill(&arr[0], buf); "
                        + "system(arr[0]); }\n")
                .build());

        // Two levels of array: the element is named by its whole index
        // path, so `arr[0][0]` is the element `0|0` of `arr`.
        out.add(MiniCase.builder("c78-r275-two-array-levels-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "void f(void) { char buf[64]; char *row[4]; "
                        + "char *arr[4][4]; read(0, buf, 64); row[0] = buf; "
                        + "arr[0][0] = row[0]; system(arr[0][0]); }\n")
                .build());

        // The sink is reached through a function pointer that the
        // callee received as a parameter: the callee cannot see what
        // the pointer names, so the name is read from the caller's
        // side and the chain continues.
        out.add(MiniCase.builder("c78-r275-funcptr-through-helper-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message(MSG)
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); call(fp, buf); }\n")
                .build());

        return out;
    }
}
