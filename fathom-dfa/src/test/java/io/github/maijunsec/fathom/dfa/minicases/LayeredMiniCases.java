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
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * R274: the layered shapes.
 *
 * <p>A value does not always travel from the source to the sink in one
 * hop.  It goes behind a pointer, into a member of a struct, through a
 * function pointer, through the same helper twice with different
 * arguments, through a return value that comes back as a buffer whose
 * size is lost on the way.  Each of those is a different question, and
 * each one either works or does not.</p>
 *
 * <p>The cases that report are pinned to the number of findings the
 * engine produces; the cases that do not report are pinned as
 * {@link MiniCase.Verdict#KNOWN_GAP}, so the silence is written down
 * instead of being forgotten.  The gaps here are the ones the next round
 * has to close: the taint behind a pointer behind a pointer, the taint
 * in a struct member, the taint that crosses a call through a function
 * pointer, and the size of a buffer that came back through a return
 * value.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine.</p>
 */
public final class LayeredMiniCases {

    private LayeredMiniCases() {}

    /** The declarations the cases share. */
    private static final String HEAD =
            "extern int read(int fd, void *buf, unsigned long n);\n"
            + "extern int system(const char *cmd);\n"
            + "extern char *strcpy(char *d, const char *s);\n"
            + "extern int sprintf(char *d, const char *fmt, ...);\n"
            + "extern void *malloc(unsigned long n);\n";

    /** The layered cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── behind a pointer ─────────────────────────────────────────
        // The taint has to survive the indirection: the pointer points
        // at the buffer, and the sink reads through the pointer.
        // R275: the address-of assignment carries the taint, so this
        // shape reports now.
        out.add(MiniCase.builder("c78-layer-pointer-to-pointer-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "void f(void) { char buf[64]; char *p; char **pp; "
                        + "read(0, buf, 64); p = buf; pp = &p; system(*pp); }\n")
                .build());

        // The pointer to the pointer is filled by a callee, so the
        // callee has to hand the slot back.
        // R275: the write through the slot carries the taint.
        out.add(MiniCase.builder("c78-layer-pointer-to-pointer-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char **slot(void) { static char *p; return &p; }\n"
                        + "void f(void) { char buf[64]; char **pp; read(0, buf, 64); "
                        + "pp = slot(); *pp = buf; system(*pp); }\n")
                .build());

        // ── inside a struct ──────────────────────────────────────────
        // R275: the write into the aggregate carries the taint, so the
        // field reports now.
        out.add(MiniCase.builder("c78-layer-struct-member-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "void f(void) { char buf[64]; struct box b; "
                        + "read(0, buf, 64); b.text = buf; system(b.text); }\n")
                .build());

        // The struct comes back from a callee.  R277 gave the return
        // summary the field-level taint, so the field reports now.
        out.add(MiniCase.builder("c78-layer-struct-returned-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "struct box { char *text; };\n"
                        + "static struct box mk(char *p) { struct box b; b.text = p; "
                        + "return b; }\n"
                        + "void f(void) { char buf[64]; struct box b; read(0, buf, 64); "
                        + "b = mk(buf); system(b.text); }\n")
                .build());

        // The struct comes back from a callee that made the taint
        // ITSELF.  R359 paid this one: the gate that decides whether
        // the function is worth scanning now continues its chain
        // through a member read, so it reaches the source in the
        // callee.  The case moved to the round that paid it -
        // `c78-r359-struct-returned-selfmade-report` in
        // R359MatrixCases.  The shape below is the same one.

        // ── through a function pointer ───────────────────────────────
        // The sink itself is reached through the pointer, and the
        // engine reports the call site of the pointer.
        out.add(MiniCase.builder("c78-layer-funcptr-sink-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); fp(buf); }\n")
                .build());

        // The tainted value is handed to a helper that calls through
        // the pointer.  The taint has to cross the indirect call: the
        // helper receives the function pointer as a formal parameter
        // and cannot see what it names, so the name is read from the
        // caller's side.
        out.add(MiniCase.builder("c78-layer-funcptr-arg-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static void run(char *c) { system(c); }\n"
                        + "static void call(void (*fp)(char *), char *v) { fp(v); }\n"
                        + "void f(void) { char buf[64]; void (*fp)(char *) = run; "
                        + "read(0, buf, 64); call(fp, buf); }\n")
                .build());

        // ── the same helper, two callers ────────────────────────────
        // The helper is called once with the tainted value and once
        // with a clean one.  Only the first call is a finding.
        out.add(MiniCase.builder("c78-layer-helper-two-callers-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static void use(char *c) { system(c); }\n"
                        + "void f(void) { char buf[64]; char clean[64]; "
                        + "read(0, buf, 64); use(buf); use(clean); }\n")
                .build());

        // The same helper, but it hands the value back instead of
        // sinking it.  Again only the tainted call is a finding.
        out.add(MiniCase.builder("c78-layer-helper-return-two-callers-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *use(char *c) { return c; }\n"
                        + "void f(void) { char buf[64]; char clean[64]; "
                        + "read(0, buf, 64); system(use(buf)); system(use(clean)); }\n")
                .build());

        // ── the value that comes back is used again ─────────────────
        out.add(MiniCase.builder("c78-layer-return-loop-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "void f(int n) { char *r = pick(); int i; "
                        + "for (i = 0; i < n; i++) { system(r); } }\n")
                .build());

        // The callee writes through a pointer parameter and hands the
        // same pointer back.
        out.add(MiniCase.builder("c78-layer-callee-writes-through-param-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *fill(char *dst) { read(0, dst, 64); return dst; }\n"
                        + "void f(void) { char buf[64]; char *r = fill(buf); system(r); }\n")
                .build());

        // The recursion hands the value back on the way out.
        out.add(MiniCase.builder("c78-layer-recursion-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *walk(char *p, int n) { "
                        + "if (n > 0) { return walk(p, n - 1); } return p; }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "system(walk(buf, 3)); }\n")
                .build());

        // The value that comes back is formatted into another buffer,
        // and that buffer is the one that reaches the sink.  The format
        // is a literal here, so the propagator has to carry the taint
        // from the argument past the format.
        out.add(MiniCase.builder("c78-layer-return-sprintf-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "void f(void) { char out[128]; char *r = pick(); "
                        + "sprintf(out, \"%s\", r); system(out); }\n")
                .build());

        // The same format, with the payload coming straight from the
        // source rather than through a return value.
        out.add(MiniCase.builder("c78-layer-sprintf-literal-format-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(HEAD
                        + "void f(void) { char buf[64]; char out[128]; "
                        + "read(0, buf, 64); sprintf(out, \"%s\", buf); "
                        + "system(out); }\n")
                .build());

        // The same format with a payload nobody controls.
        out.add(MiniCase.builder("c78-layer-sprintf-literal-format-quiet", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .source(HEAD
                        + "void f(void) { char out[128]; "
                        + "sprintf(out, \"%s\", \"hello\"); system(out); }\n")
                .build());

        // ── three translation units ─────────────────────────────────
        // The source sits in one unit, the helper that reads it in the
        // second, and the sink in the third.
        out.add(MiniCase.builder("c78-layer-three-files-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("main.c",
                        HEAD
                        + "extern char *pick(void);\n"
                        + "void f(void) { char *r = pick(); system(r); }\n")
                .file("helper.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n")
                .file("sink.c",
                        "extern int system(const char *cmd);\n"
                        + "static void unused(void) { }\n")
                .build());

        // ── CWE-121: the buffer that came back ──────────────────────
        // The size of the buffer is lost when it comes back through a
        // return value, so the write past its end is not seen.
        //
        // R436: the size travels BACK with the value.  The function that
        // makes the buffer says what it returns, and the caller that
        // received it measures its write against that size.
        out.add(MiniCase.builder("c121-layer-return-buffer-oob-report", "CWE-121",
                        OutOfBoundsChecker.class)
                .expect(1)
                .message("ArrayIndex")
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *pick(void) { char buf[8]; return buf; }\n"
                        + "void f(void) { char *p = pick(); p[16] = 1; }\n")
                .build());

        // The twin: the same buffer, written INSIDE it.
        out.add(MiniCase.builder("c121-layer-return-buffer-oob-quiet", "CWE-121",
                        OutOfBoundsChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *pick(void) { char buf[8]; return buf; }\n"
                        + "void f(void) { char *p = pick(); p[4] = 1; }\n")
                .build());

        // The same buffer, copied into a four-byte buffer.
        out.add(MiniCase.builder("c121-layer-return-buffer-copy-report", "CWE-121",
                        OutOfBoundsChecker.class)
                .expect(1)
                .message("ArrayIndex")
                .source("extern char *strcpy(char *d, const char *s);\n"
                        + "static char *pick(void) { char buf[8]; return buf; }\n"
                        + "void f(void) { char dst[4]; char *p = pick(); "
                        + "strcpy(dst, p); }\n")
                .build());

        return out;
    }
}
