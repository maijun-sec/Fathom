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
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.ReturnStackAddressChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;

/**
 * The cross-procedural cases: the fact has to travel from one function
 * to another before the checker can see it.
 *
 * <p>The per-rule cases in {@link RuleMiniCases} are one function wide.
 * That is enough to ask whether a rule fires, and not enough to ask
 * whether the rule fires when the interesting part of the program is
 * somewhere else - the caller, the callee, the return value, the struct
 * field, the global.  These cases put the interesting part there.</p>
 *
 * <p>The measurements behind these cases are not what one would guess.
 * The taint crosses a call, and it crosses three calls, and it crosses
 * the file boundary as well - but it does <em>not</em> cross a struct
 * field, a return value or a global.  The memory-safety summaries
 * behave the other way round: the use-after-free crosses the call and
 * the file boundary, while the double free, the leak and the
 * out-of-bounds access do not.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.  Where the two
 * differ, the case says so: {@link MiniCase.Verdict#KNOWN_GAP} for a
 * rule that stays silent on a shape it has to catch, and
 * {@link MiniCase.Verdict#KNOWN_FALSE_POSITIVE} for a rule that fires on
 * a shape it must not touch.</p>
 */
public final class CrossProcMiniCases {

    private CrossProcMiniCases() {}

    /** The cross-procedural cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── CWE-78: the taint crosses one call ───────────────────────
        out.add(MiniCase.builder("c78-xproc1-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static void run_cmd(char *cmd) { system(cmd); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); run_cmd(buf); }\n")
                .build());

        // ── CWE-78: the taint crosses two calls ──────────────────────
        out.add(MiniCase.builder("c78-xproc2-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static void inner(char *cmd) { system(cmd); }\n"
                        + "static void outer(char *cmd) { inner(cmd); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); outer(buf); }\n")
                .build());

        // ── CWE-78: the middle frame copies the parameter into a local ──
        out.add(MiniCase.builder("c78-xproc3-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static void inner(char *cmd) { char *local = cmd; system(local); }\n"
                        + "static void outer(char *cmd) { inner(cmd); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); outer(buf); }\n")
                .build());

        // ── CWE-78: the taint travels through a struct field ─────────
        // The field is written by the source and read by the sink, and
        // the field is the only thing in between.  The engine stays
        // silent: the taint is a fact about a variable, and a member
        // of a struct is not the variable the fact is attached to.
        out.add(MiniCase.builder("c78-xprocfield-report", "CWE-78", TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("struct msg { char text[64]; };\n"
                        + "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static void send(struct msg *m) { system(m->text); }\n"
                        + "void f(void) { struct msg m; read(0, m.text, 64); send(&m); }\n")
                .build());

        // ── CWE-78: the taint travels through a return value ─────────
        // The callee hands the pointer back, and the caller sinks it.
        // R274: the summary of the taint a function returns says which
        // of the caller's values reach the result, so the taint of the
        // argument comes back with the pointer.
        out.add(MiniCase.builder("c78-xprocret-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static char *pick(char *s) { return s; }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); system(pick(buf)); }\n")
                .build());

        // ── CWE-78: the taint travels through a global ───────────────
        // The global is written by the source and read by the sink.
        // R279: the file-scope variable is found in the TAC's own
        // table and keyed by its scope, so the taint crosses the
        // function boundary whatever the variable is called.
        out.add(MiniCase.builder("c78-xprocglobal-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static char shared[64];\n"
                        + "static void run_cmd(void) { system(shared); }\n"
                        + "void f(void) { read(0, shared, 64); run_cmd(); }\n")
                .build());

        // ── CWE-78: the value that reaches the sink is a literal ─────
        // The taint stops at the call: the argument of the second call
        // is a string literal, not the buffer that was read into.
        out.add(MiniCase.builder("c78-xproc-safe-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static void run_cmd(char *cmd) { system(cmd); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "run_cmd(\"ls\"); }\n")
                .build());

        // ── CWE-416: the free happens in the callee ───────────────────
        // The use-after-free summary crosses the call: the callee frees
        // the block and the caller uses it afterwards.
        out.add(MiniCase.builder("c416-xproc-report", "CWE-416", UseAfterFreeChecker.class)
                .expect(1)
                .message("PointerUse reached Freed")
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "extern void use(char *p);\n"
                        + "static void release(void *p) { free(p); }\n"
                        + "void f(void) { char *p = malloc(10); release(p); use(p); }\n")
                .build());

        // ── CWE-415: both frees happen in the callee ──────────────────
        // R273: the free is bound to the call site now, so the two
        // calls that free the caller's variable are two frees of one
        // block.
        out.add(MiniCase.builder("c415-xproc-report", "CWE-415", DoubleFreeChecker.class)
                .expect(1)
                .message("FreeSink reached Freed")
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "static void release(void *p) { free(p); }\n"
                        + "void f(void) { char *p = malloc(10); release(p); release(p); }\n")
                .build());

        out.add(MiniCase.builder("c415-xproc-single-quiet", "CWE-415",
                        DoubleFreeChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "static void release(void *p) { free(p); }\n"
                        + "void f(void) { char *p = malloc(10); release(p); }\n")
                .build());

        out.add(MiniCase.builder("c415-xproc-realloc-quiet", "CWE-415",
                        DoubleFreeChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "static void release(void *p) { free(p); }\n"
                        + "void f(void) { char *p = malloc(10); release(p); "
                        + "p = (char *)malloc(10); release(p); }\n")
                .build());

        out.add(MiniCase.builder("c415-xproc-use-quiet", "CWE-415",
                        DoubleFreeChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "extern void use(char *p);\n"
                        + "static void release(void *p) { free(p); }\n"
                        + "void f(void) { char *p = malloc(10); release(p); use(p); }\n")
                .build());

        // ── CWE-401: the allocation happens in the callee ────────────
        // The allocation point sits in the callee and the block reaches
        // the caller through the return value; the caller never frees
        // it, so the leak belongs to the caller.
        out.add(MiniCase.builder("c401-xproc-report", "CWE-401", MemoryLeakChecker.class)
                .expect(1)
                .message("Allocation returned by")
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "void f(void) { char *p = make_buffer(); }\n")
                .build());

        // The caller drops the block: nobody can free it any more.
        out.add(MiniCase.builder("c401-xproc-dropped-report", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(1)
                .message("Allocation returned by")
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "void f(void) { make_buffer(); }\n")
                .build());

        // The caller frees the block: no leak.
        out.add(MiniCase.builder("c401-xproc-freed-quiet", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "void f(void) { char *p = make_buffer(); free(p); }\n")
                .build());

        // The caller hands the block back: the leak, if there is one, is
        // one frame up.
        out.add(MiniCase.builder("c401-xproc-returned-quiet", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "char *f(void) { char *p = make_buffer(); return p; }\n")
                .build());

        // The caller keeps the block in a file-scope variable: that
        // variable lives for the lifetime of the program, so it cannot
        // leak out of the function that writes it.
        out.add(MiniCase.builder("c401-xproc-global-quiet", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *kept;\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "void f(void) { char *p = make_buffer(); kept = p; }\n")
                .build());

        // Two frames: the allocation is two calls away, and the summary
        // follows it there.
        out.add(MiniCase.builder("c401-xproc-two-levels-report", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(1)
                .message("Allocation returned by")
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "static char *wrapper(void) { return make_buffer(); }\n"
                        + "void f(void) { char *p = wrapper(); }\n")
                .build());

        // The callee keeps the block in a global of its own: the caller
        // that drops it has not lost anything.
        out.add(MiniCase.builder("c401-xproc-cached-quiet", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *kept;\n"
                        + "static char *make_buffer(void) { char *p = (char *)malloc(32); "
                        + "kept = p; return p; }\n"
                        + "void f(void) { char *p = make_buffer(); }\n")
                .build());

        // The caller hands the block to a helper that frees it.
        out.add(MiniCase.builder("c401-xproc-helper-frees-quiet", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "static void drop(char *q) { free(q); }\n"
                        + "void f(void) { char *p = make_buffer(); drop(p); }\n")
                .build());

        // The callee frees the block and returns it: that is a
        // use-after-free, and a leak summary must not report it as a
        // leak.
        out.add(MiniCase.builder("c401-xproc-uaf-callee-quiet", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(0)
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern void free(void *p);\n"
                        + "static char *make_buffer(void) { char *p = (char *)malloc(32); "
                        + "free(p); return p; }\n"
                        + "void f(void) { char *p = make_buffer(); }\n")
                .build());

        // The caller hands the block to a function that does not free
        // it.  The block is still the caller's and nobody frees it, so
        // the rule has to catch it - the engine stays silent, because
        // the fate of a block that travels into another call is not
        // decided yet.
        out.add(MiniCase.builder("c401-xproc-passed-on-report", "CWE-401",
                        MemoryLeakChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("extern void *malloc(unsigned long n);\n"
                        + "static char *make_buffer(void) { return (char *)malloc(32); }\n"
                        + "static void use(char *q) { (void)q; }\n"
                        + "void f(void) { char *p = make_buffer(); use(p); }\n")
                .build());

        // ── CWE-125: the index comes from a callee ────────────────────
        // The engine stays silent: inside the callee the array is a
        // parameter, and the size of the array the caller owns does not
        // travel with it.
        out.add(MiniCase.builder("c125-xproc-report", "CWE-125",
                        OutOfBoundsReadNarrowChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("extern int getIndex(void);\n"
                        + "extern int pick(int *a, int i);\n"
                        + "void f(void) { int arr[10]; int i = getIndex(); int x = pick(arr, i); }\n")
                .build());

        // ── CWE-787: the index comes from a callee ────────────────────
        // The engine stays silent, for the same reason as the read.
        out.add(MiniCase.builder("c787-xproc-report", "CWE-787",
                        OutOfBoundsWriteNarrowChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("extern int getIndex(void);\n"
                        + "extern void store(int *a, int i);\n"
                        + "void f(void) { int arr[10]; int i = getIndex(); store(arr, i); }\n")
                .build());

        // ── CWE-190: the operand of the addition comes from a callee ──
        // The engine stays silent: the addition that overflows happens
        // inside the callee, where the operand is a parameter of unknown
        // value.
        out.add(MiniCase.builder("c190-xproc-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("extern int getInt(void);\n"
                        + "extern int bump(int x);\n"
                        + "void f(void) { int a = getInt(); int b = bump(a); }\n")
                .build());

        // ── CWE-562: the address of a local travels out ──────────────
        // The engine reports it: the stack address does not stop at the
        // call, the wrapper hands the same address on.
        out.add(MiniCase.builder("c562-xproc-report", "CWE-562",
                        ReturnStackAddressChecker.class)
                .expect(1)
                .message("Return of stack variable address")
                .source("static int *inner(void) { int x = 1; return &x; }\n"
                        + "int *outer(void) { return inner(); }\n"
                        + "int main() { return 0; }\n")
                .build());

        return out;
    }
}
