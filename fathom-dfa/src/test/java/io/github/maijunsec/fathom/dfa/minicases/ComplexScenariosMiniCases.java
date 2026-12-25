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
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;

/**
 * R273: the complex shapes.
 *
 * <p>The other case files ask one question each about a small shape.
 * This one asks about the shapes that are <em>composed</em>: a taint
 * that crosses three frames, a free that happens two frames deep, a
 * constant index into an array that sits in a struct, a product whose
 * result is narrowed before it is used as an index.  These are the
 * shapes real code has, and they are where a rule that works on the
 * small shape can still be wrong.</p>
 *
 * <p>Every expectation here is the <em>measured</em> verdict of the
 * engine.  Six of the twenty-two cases are gaps: the rule has to catch
 * those, and the engine does not.  They are written down rather than
 * left out, because a gap that is not written down is a gap that
 * nobody is working on.</p>
 */
public final class ComplexScenariosMiniCases {

    private ComplexScenariosMiniCases() {}

    /** The complex scenarios. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        String io = "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern int system(const char *cmd);\n"
                + "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n";

        // ── CWE-78: the taint crosses three frames ───────────────────
        out.add(MiniCase.builder("c78-complex-three-frames-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(io
                        + "static void inner(char *c) { system(c); }\n"
                        + "static void middle(char *c) { inner(c); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); middle(buf); }\n")
                .build());

        // ── CWE-78: the taint rides on a struct field ────────────────
        // The engine stays silent: the taint is a fact about a
        // variable, and it does not follow the value into the field it
        // is stored in.
        out.add(MiniCase.builder("c78-complex-struct-field-report", "CWE-78",
                        TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source(io
                        + "struct cmd { char text[64]; };\n"
                        + "void f(void) { struct cmd c; read(0, c.text, 64); "
                        + "system(c.text); }\n")
                .build());

        // ── CWE-78: the taint rides on a global, read by a callee ────
        // R279: the file-scope variable is found in the TAC's own
        // table and keyed by its scope, so the taint of the global
        // reaches the reader whatever the variable is called.  The
        // long-name counterpart of this shape is
        // `c78-taint-global-arg-report`.
        out.add(MiniCase.builder("c78-complex-global-callee-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(io
                        + "static char shared[64];\n"
                        + "static void run_cmd(void) { system(shared); }\n"
                        + "void f(void) { read(0, shared, 64); run_cmd(); }\n")
                .build());

        // ── CWE-78: the taint rides on a global, read in place ───────
        // The same global, read by the sink in the same function: the
        // engine sees this one.
        out.add(MiniCase.builder("c78-complex-global-direct-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(io
                        + "static char shared[64];\n"
                        + "void f(void) { read(0, shared, 64); system(shared); }\n")
                .build());

        // ── CWE-78: the taint rides on an array element ──────────────
        // R276: the row the source filled is the row the sink reads.
        // The element is named by its whole index path, so the source
        // that writes into `slot[1]` taints that row and not the
        // array.
        out.add(MiniCase.builder("c78-complex-array-element-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(io
                        + "void f(void) { char slot[4][64]; read(0, slot[1], 64); "
                        + "system(slot[1]); }\n")
                .build());

        // ── CWE-78: the taint comes back from a call ────────────────
        // R274: the value a callee returns carries the taint the
        // callee holds - the summary says which of the caller's values
        // reach it.
        out.add(MiniCase.builder("c78-complex-return-value-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(io
                        + "static char *pick(void) { char buf[64]; read(0, buf, 64); "
                        + "return buf; }\n"
                        + "void f(void) { system(pick()); }\n")
                .build());

        // ── CWE-78: the sink sits in a loop ─────────────────────────
        out.add(MiniCase.builder("c78-complex-loop-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(io
                        + "void f(int n) { char buf[64]; int i; read(0, buf, 64);\n"
                        + "  for (i = 0; i < n; i++) { system(buf); } }\n")
                .build());

        // ── CWE-78: the taint is copied into a second buffer ────────
        // The engine stays silent on the copy itself - strcpy is in the
        // sink family and in the propagator family at the same time,
        // and the propagator wins.  The taint that the copy carries
        // does reach the sink that follows it.
        out.add(MiniCase.builder("c78-complex-copy-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source(io
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "void f(void) { char buf[64]; char copy[64]; "
                        + "read(0, buf, 64); strcpy(copy, buf); system(copy); }\n")
                .build());

        // ── CWE-78, cross file: the source is in the other unit ─────
        out.add(MiniCase.builder("c78-complex-xtu-source-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("load.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "void load(char *buf) { read(0, buf, 64); }\n")
                .file("main.c",
                        "extern int system(const char *cmd);\n"
                        + "extern void load(char *buf);\n"
                        + "void f(void) { char buf[64]; load(buf); system(buf); }\n")
                .build());

        // ── CWE-78, cross file: the sink is in the other unit ───────
        out.add(MiniCase.builder("c78-complex-xtu-sink-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("sink.c",
                        "extern int system(const char *cmd);\n"
                        + "void run_cmd(char *c) { system(c); }\n")
                .file("main.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern void run_cmd(char *c);\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "run_cmd(buf); }\n")
                .build());

        // ── CWE-416: the free happens two frames deep ───────────────
        // R438: the summary of "which parameters does this callee
        // free" is now a fixed point over the call graph, so the free
        // reaches the caller through two frames.
        out.add(MiniCase.builder("c416-complex-two-frames-report", "CWE-416",
                        UseAfterFreeChecker.class)
                .expect(1)
                .message("PointerUse reached Freed")
                .source(io
                        + "extern void use(char *p);\n"
                        + "static void drop(char *p) { free(p); }\n"
                        + "static void release(char *p) { drop(p); }\n"
                        + "void f(void) { char *p = (char *)malloc(10); "
                        + "release(p); use(p); }\n")
                .build());

        // ── CWE-416: two frames deep, but the pointer is not used ───
        out.add(MiniCase.builder("c416-complex-two-frames-quiet", "CWE-416",
                        UseAfterFreeChecker.class)
                .expect(0)
                .source(io
                        + "extern void use(char *p);\n"
                        + "static void drop(char *p) { free(p); }\n"
                        + "static void release(char *p) { drop(p); }\n"
                        + "void f(void) { char *p = (char *)malloc(10); "
                        + "release(p); }\n")
                .build());

        // ── CWE-415: the free is in the callee, the free is in the
        //    caller ─────────────────────────────────────────────────
        out.add(MiniCase.builder("c415-complex-callee-and-caller-report",
                        "CWE-415", DoubleFreeChecker.class)
                .expect(1)
                .message("FreeSink reached Freed")
                .source(io
                        + "static void drop(char *p) { free(p); }\n"
                        + "void f(void) { char *p = (char *)malloc(10); "
                        + "drop(p); free(p); }\n")
                .build());

        // ── CWE-415: the block is reallocated between the two frees ─
        out.add(MiniCase.builder("c415-complex-realloc-quiet", "CWE-415",
                        DoubleFreeChecker.class)
                .expect(0)
                .source(io
                        + "static void drop(char *p) { free(p); }\n"
                        + "void f(void) { char *p = (char *)malloc(10); "
                        + "drop(p); p = (char *)malloc(10); drop(p); }\n")
                .build());

        // ── CWE-121: a constant index into a struct member array ────
        out.add(MiniCase.builder("c121-complex-struct-member-report", "CWE-121",
                        OutOfBoundsChecker.class)
                .expect(2)
                .message("ArrayIndex")
                .source("struct holder { char text[8]; int id; };\n"
                        + "void f(struct holder *h) { h->text[9] = 1; }\n")
                .build());

        // ── CWE-121: a constant index into a nested array ───────────
        out.add(MiniCase.builder("c121-complex-nested-array-report", "CWE-121",
                        OutOfBoundsChecker.class)
                .expect(1)
                .message("ArrayIndex")
                .source("void f(void) { int grid[4][4]; grid[2][5] = 1; }\n")
                .build());

        // ── CWE-121: a constant index into a heap buffer ────────────
        out.add(MiniCase.builder("c121-complex-heap-buffer-report", "CWE-121",
                        OutOfBoundsChecker.class)
                .expect(2)
                .message("ArrayIndex")
                .source("extern void *malloc(unsigned long n);\n"
                        + "void f(void) { char *p = (char *)malloc(8); p[16] = 1; }\n")
                .build());

        // ── CWE-125: an unknown index into a struct member array ────
        out.add(MiniCase.builder("c125-complex-struct-member-report", "CWE-125",
                        OutOfBoundsReadNarrowChecker.class)
                .expect(2)
                .message("Out-of-bounds read")
                .source("struct holder { char text[8]; int id; };\n"
                        + "extern int getIndex(void);\n"
                        + "void f(struct holder *h) { int i = getIndex(); "
                        + "char c = h->text[i]; }\n")
                .build());

        // ── CWE-190: a product and a sum of unknown values ──────────
        out.add(MiniCase.builder("c190-complex-product-sum-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(2)
                .message("Integer overflow")
                .source("extern int getInt(void);\n"
                        + "void f(void) { int a = getInt(); int b = getInt(); "
                        + "int c = getInt(); int d = a * b + c; }\n")
                .build());

        // ── CWE-190: the allocation size is a product plus a constant ─
        out.add(MiniCase.builder("c190-complex-alloc-size-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(2)
                .message("Integer overflow")
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern int getCount(void);\n"
                        + "void f(void) { int n = getCount(); "
                        + "char *p = (char *)malloc(n * 4 + 8); }\n")
                .build());

        // ── CWE-190: a narrowed value used as an index ──────────────
        out.add(MiniCase.builder("c190-complex-narrow-index-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("narrowing conversion")
                .source("extern long getLong(void);\n"
                        + "void f(void) { long l = getLong(); int a[10]; "
                        + "a[(short)l] = 1; }\n")
                .build());

        // ── CWE-190: a shift by a count nobody can bound ────────────
        out.add(MiniCase.builder("c190-complex-shift-count-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("shift count")
                .source("extern int getInt(void);\n"
                        + "void f(void) { int a = getInt(); int b = getInt(); "
                        + "int c = a << b; }\n")
                .build());

        // ── CWE-190: a narrow value stored into an int ──────────────
        out.add(MiniCase.builder("c190-complex-narrow-value-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("narrowing conversion")
                .source("extern long getLong(void);\n"
                        + "void f(void) { long l = getLong(); int i = (short)l; }\n")
                .build());

        return out;
    }
}
