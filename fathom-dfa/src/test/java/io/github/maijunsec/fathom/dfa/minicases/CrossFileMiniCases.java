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
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.FormatStringNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;

/**
 * The cross-file cases: the two halves of the program live in different
 * translation units.
 *
 * <p>A translation unit is the unit the compiler and the linker work
 * with, and it is also the unit the analysis is tempted to stop at: the
 * summary of a function is built from the body the analyser can see,
 * and a body in another file is a body it cannot see.  These cases ask
 * the question directly - the helper is in one file, the caller in
 * another, and the two files are in the same store.</p>
 *
 * <p>The measured answer is that the summary does span the file
 * boundary: the taint, the use-after-free, the out-of-bounds access,
 * the buffer error and the format string are all reported across two
 * files.  What does not cross is the double free, the leak, and the
 * taint that travels through a global - and the last one does not cross
 * a single file either (see the cross-procedural file), so the file
 * boundary is not what stops it.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class CrossFileMiniCases {

    private CrossFileMiniCases() {}

    /** The cross-file cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── CWE-78: the sink lives in the other translation unit ────
        // The sink is in one file and the source in the other: the
        // summary of the other file's function is what carries the
        // taint, and it is there.
        out.add(MiniCase.builder("c78-xtu-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("sink.c",
                        "extern int system(const char *cmd);\n"
                        + "void run_cmd(char *cmd) { system(cmd); }\n")
                .file("main.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern void run_cmd(char *cmd);\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); run_cmd(buf); }\n")
                .build());

        // ── CWE-78: the source lives in the other translation unit ───
        // The other way round: the source is in the other file and the
        // sink is here.  The taint is attached to the buffer in this
        // file, and the call into the other file is what fills it.
        out.add(MiniCase.builder("c78-xtu2-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("reader.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "void load(char *buf) { read(0, buf, 64); }\n")
                .file("main.c",
                        "extern int system(const char *cmd);\n"
                        + "extern void load(char *buf);\n"
                        + "void f(void) { char buf[64]; load(buf); system(buf); }\n")
                .build());

        // ── CWE-78: the taint travels through a global of another unit ─
        // R279: the file-scope variable is found in the TAC's own
        // table, and a variable with external linkage is one object
        // for the whole program, so the taint crosses the file
        // boundary.
        out.add(MiniCase.builder("c78-xtuglobal-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .file("shared.c",
                        "extern int read(int fd, void *buf, unsigned long n);\n"
                        + "char shared[64];\n"
                        + "void load(void) { read(0, shared, 64); }\n")
                .file("main.c",
                        "extern int system(const char *cmd);\n"
                        + "extern char shared[64];\n"
                        + "extern void load(void);\n"
                        + "void f(void) { load(); system(shared); }\n")
                .build());

        // ── CWE-78: the two units have no flow between them ─────────
        out.add(MiniCase.builder("c78-xtu-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .file("sink.c",
                        "extern int system(const char *cmd);\n"
                        + "void run_cmd(char *cmd) { system(cmd); }\n")
                .file("main.c",
                        "extern void run_cmd(char *cmd);\n"
                        + "void f(void) { run_cmd(\"ls\"); }\n")
                .build());

        // ── CWE-416: the free is in one unit, the use in the other ──
        out.add(MiniCase.builder("c416-xtu-report", "CWE-416", UseAfterFreeChecker.class)
                .expect(1)
                .message("PointerUse reached Freed")
                .file("mem.c",
                        "extern void free(void *p);\n"
                        + "void release(void *p) { free(p); }\n")
                .file("main.c",
                        "extern void *malloc(unsigned long n);\n"
                        + "extern void use(char *p);\n"
                        + "extern void release(void *p);\n"
                        + "void f(void) { char *p = malloc(10); release(p); use(p); }\n")
                .build());

        // ── CWE-415: the two frees are in the other unit ────────────
        // R273: the free is bound to the call site now, and the call
        // site carries the file it is in, so the other file's callee
        // frees the caller's variable just as the same file's does.
        out.add(MiniCase.builder("c415-xtu-report", "CWE-415", DoubleFreeChecker.class)
                .expect(1)
                .message("FreeSink reached Freed")
                .file("mem.c",
                        "extern void free(void *p);\n"
                        + "void release(void *p) { free(p); }\n")
                .file("main.c",
                        "extern void *malloc(unsigned long n);\n"
                        + "extern void release(void *p);\n"
                        + "void f(void) { char *p = malloc(10); release(p); release(p); }\n")
                .build());

        // ── CWE-401: the allocation is in the other unit ────────────
        // The allocation point sits in the other file and the block
        // reaches this one through the return value; the caller never
        // frees it, so the leak belongs to the caller.
        out.add(MiniCase.builder("c401-xtu-report", "CWE-401", MemoryLeakChecker.class)
                .expect(1)
                .message("Allocation returned by")
                .file("mem.c",
                        "extern void *malloc(unsigned long n);\n"
                        + "char *make_buffer(void) { return (char *)malloc(32); }\n")
                .file("main.c",
                        "extern char *make_buffer(void);\n"
                        + "void f(void) { char *p = make_buffer(); }\n")
                .build());

        // ── CWE-125: the array is a global of the other unit ───────
        // The size of the array is in the other file, and the
        // out-of-bounds access is reported anyway.
        out.add(MiniCase.builder("c125-xtu-report", "CWE-125",
                        OutOfBoundsReadNarrowChecker.class)
                .expect(2)
                .message("Out-of-bounds read")
                .file("table.c", "int shared_table[10];\n")
                .file("main.c",
                        "extern int shared_table[10];\n"
                        + "extern int getIndex(void);\n"
                        + "void f(void) { int i = getIndex(); int x = shared_table[i]; }\n")
                .build());

        // ── CWE-787: the array is a global of the other unit ───────
        out.add(MiniCase.builder("c787-xtu-report", "CWE-787",
                        OutOfBoundsWriteNarrowChecker.class)
                .expect(2)
                .message("Out-of-bounds write")
                .file("table.c", "int shared_table[10];\n")
                .file("main.c",
                        "extern int shared_table[10];\n"
                        + "extern int getIndex(void);\n"
                        + "void f(void) { int i = getIndex(); shared_table[i] = 1; }\n")
                .build());

        // ── CWE-119: the destination is a global of the other unit ──
        out.add(MiniCase.builder("c119-xtu-report", "CWE-119",
                        BufferBoundsNarrowChecker.class)
                .expect(1)
                .message("Buffer error")
                .file("buffer.c", "char shared_buffer[64];\n")
                .file("main.c",
                        "extern char shared_buffer[64];\n"
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "extern char *getStr(void);\n"
                        + "void f(void) { strcpy(shared_buffer, getStr()); }\n")
                .build());

        // ── CWE-134: the format string crosses the file boundary ───
        out.add(MiniCase.builder("c134-xtu-report", "CWE-134",
                        FormatStringNarrowChecker.class)
                .expect(1)
                .message("Format string")
                .file("printer.c",
                        "extern int printf(const char *fmt, ...);\n"
                        + "void emit(const char *s) { printf(s); }\n")
                .file("main.c",
                        "extern void emit(const char *s);\n"
                        + "extern char *getStr(void);\n"
                        + "void f(void) { emit(getStr()); }\n")
                .build());

        return out;
    }
}
