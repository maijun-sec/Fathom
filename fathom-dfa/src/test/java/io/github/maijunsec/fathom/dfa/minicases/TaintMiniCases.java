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
 * The taint cases: the shapes a tainted value takes on its way from a
 * source to a sink.
 *
 * <p>The per-rule cases ask whether the checker fires at all.  These
 * cases ask whether it fires on the shapes real code uses: the value is
 * copied, it is formatted into another buffer, it is opened as a file,
 * it comes from the environment, it is sunk inside a loop, it is sunk
 * through a recursive helper, it is sanitized on the way.  Each of
 * those is a different path the taint has to travel, and each one
 * either works or does not.</p>
 *
 * <p>Two of the measurements here are worth reading carefully.  The
 * taint does not survive an array element - not the store into it and
 * not the load out of it - and that is why a value that is copied
 * element by element arrives at the sink clean.  And a tainted size
 * reaches {@code malloc}, because {@code malloc} is in the sink family
 * and the size is its first argument.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class TaintMiniCases {

    private TaintMiniCases() {}

    /** The taint cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── CWE-78: the tainted value is copied with strcpy ─────────
        // The engine stays silent.  strcpy is in the sink family, but
        // it is also a known taint propagator: the checker treats the
        // call as a step of the flow rather than as the end of it, so
        // the value that is copied into the destination is never
        // reported.
        out.add(MiniCase.builder("c78-taint-strcpy-report", "CWE-78", TaintChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "void f(void) { char buf[64]; char copy[64]; "
                        + "read(0, buf, 64); strcpy(copy, buf); }\n")
                .build());

        // ── CWE-78: the tainted value is formatted into a buffer ────
        out.add(MiniCase.builder("c78-taint-sprintf-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted format string flows into sprintf")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int sprintf(char *d, const char *fmt, ...);\n"
                        + "void f(void) { char buf[64]; char out[128]; "
                        + "read(0, buf, 64); sprintf(out, buf); }\n")
                .build());

        // ── CWE-78: the tainted value opens a file ───────────────────
        out.add(MiniCase.builder("c78-taint-fopen-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into fopen")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern void *fopen(const char *path, const char *mode);\n"
                        + "void f(void) { char path[64]; read(0, path, 64); "
                        + "fopen(path, \"r\"); }\n")
                .build());

        // ── CWE-78: the source is the environment ───────────────────
        out.add(MiniCase.builder("c78-taint-getenv-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern char *getenv(const char *name);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(void) { char *cmd = getenv(\"PATH\"); system(cmd); }\n")
                .build());

        // ── CWE-78: the sink is inside a loop ───────────────────────
        out.add(MiniCase.builder("c78-taint-loop-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(int n) { char buf[64]; int i;\n"
                        + "  read(0, buf, 64);\n"
                        + "  for (i = 0; i < n; i++) { system(buf); } }\n")
                .build());

        // ── CWE-78: the taint is set in two branches ────────────────
        // The copy is an ELEMENT copy, so the taint rides on the
        // element of `cmd` and the sink reads the object as a whole:
        // the engine reports it.  R324 - the case used to be a known
        // gap, and the comment blamed the branch; the branch was not
        // the reason, the element was.  The branch question has a case
        // of its own below.
        out.add(MiniCase.builder("c78-taint-switch-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(int k) { char buf[64]; char cmd[64];\n"
                        + "  switch (k) { case 1: read(0, buf, 64); cmd[0] = buf[0]; break;\n"
                        + "           default: cmd[0] = 'x'; break; }\n"
                        + "  system(cmd); }\n")
                .build());

        // ── CWE-78: the same branch, but the WHOLE value ────────────
        // The pointer is assigned in one arm and in the other one, and
        // the sink reads the MERGED value - the TAC's `Phi`.  R325: the
        // taint crosses the merge, so the engine reports it.
        out.add(MiniCase.builder("c78-taint-switch-pointer", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(int k) { char buf[64]; char *cmd;\n"
                        + "  switch (k) { case 1: read(0, buf, 64); cmd = buf; break;\n"
                        + "           default: cmd = \"x\"; break; }\n"
                        + "  system(cmd); }\n")
                .build());

        // ── CWE-78: the taint goes through a conditional expression ─
        // The conditional expression lowers to a MERGE - the TAC's
        // `Phi` - so R325's merge rule reaches it: the value of a
        // conditional expression is the union of its arms.
        out.add(MiniCase.builder("c78-taint-ternary-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(int k) { char buf[64]; char other[64];\n"
                        + "  read(0, buf, 64);\n"
                        + "  system(k ? buf : other); }\n")
                .build());

        // ── CWE-134: the tainted value is the format string ─────────
        out.add(MiniCase.builder("c134-taint-printf-report", "CWE-134", TaintChecker.class)
                .expect(1)
                .message("Tainted format string flows into printf")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int printf(const char *fmt, ...);\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); printf(buf); }\n")
                .build());

        // ── CWE-78: the taint travels through a recursive helper ────
        // Three findings for one flow: the sink is reported once
        // directly and once per level of the recursion that reaches it.
        // The count is pinned, because a change in it is a change in
        // how often the same weakness is reported.
        out.add(MiniCase.builder("c78-taint-recursive-report", "CWE-78", TaintChecker.class)
                .expect(3)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "static void walk(char *cmd, int depth) {\n"
                        + "  if (depth > 0) { walk(cmd, depth - 1); } else { system(cmd); }\n"
                        + "}\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); walk(buf, 3); }\n")
                .build());

        // ── CWE-78: the tainted value is written to a file ──────────
        out.add(MiniCase.builder("c78-taint-write-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into write")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern long write(int fd, const void *buf, unsigned long n);\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); write(1, buf, 64); }\n")
                .build());

        // ── CWE-78: the tainted value is put in an array element ────
        // R275: the taint follows the value into the array element it
        // is stored in, so the element carries it to the sink.
        out.add(MiniCase.builder("c78-taint-array-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(void) { char buf[64]; char *slot[4];\n"
                        + "  read(0, buf, 64); slot[0] = buf; system(slot[0]); }\n")
                .build());

        // ── CWE-78: the tainted size reaches the allocation ─────────
        out.add(MiniCase.builder("c78-taint-malloc-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into malloc")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern void *malloc(unsigned long n);\n"
                        + "void f(void) { unsigned long n = 0; read(0, &n, sizeof n); "
                        + "char *p = (char *)malloc(n); }\n")
                .build());

        // ── CWE-78: the sink is reached through a function pointer ──
        // The call carries the name of the POINTER, so the sink is not
        // recognised - unless the pointer's value is read, and the value
        // is the name of the function it holds.  R413 reads it.
        out.add(MiniCase.builder("c78-taint-funcptr-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "void f(void) { char buf[64]; cmd_fn fn = system;\n"
                        + "  read(0, buf, 64); fn(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the pointer holds a target that
        //    is not a sink.  The pair is the other half: the same
        //    program with a different target, and the target is what
        //    says whether the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "void f(void) { char buf[64]; cmd_fn fn = safe;\n"
                        + "  read(0, buf, 64); fn(buf); }\n")
                .build());

        // ── CWE-78: the sink is reached through a function pointer that
        //    holds the ADDRESS of the sink ──
        // The address of an object is a VALUE inside a constant in
        // the IR, so the reader of the program's function-pointer
        // targets saw a constant it did not know - and the binding
        // was never recorded.  R414 reads it.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "void f(void) { char buf[64]; cmd_fn fn = &system;\n"
                        + "  read(0, buf, 64); fn(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the pointer holds the
        //    address of a target that is not a sink ──
        // The pair is the other half: the same program with a
        // different target, and the target is what says whether
        // the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "void f(void) { char buf[64]; cmd_fn fn = &safe;\n"
                        + "  read(0, buf, 64); fn(buf); }\n")
                .build());

        // ── CWE-78: the sink is reached through a DIRECT pointer
        //    declarator that holds the ADDRESS of the sink ──
        // The recovery of a pointer-to-function declaration reads
        // the initializer out of the raw signature, and it accepted
        // a plain identifier only - so the address did not match and
        // the whole declaration was dropped.  R415 reads it.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-direct-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(void) { char buf[64];\n"
                        + "  int (*fp)(const char *) = &system;\n"
                        + "  read(0, buf, 64); fp(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the pointer holds the
        //    address of a target that is not a sink ──
        // The pair is the other half: the same program with a
        // different target, and the target is what says whether
        // the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-direct-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "void f(void) { char buf[64];\n"
                        + "  int (*fp)(const char *) = &safe;\n"
                        + "  read(0, buf, 64); fp(buf); }\n")
                .build());

        // ── CWE-78: the sink is reached through a FILE-SCOPE
        //    function pointer ──
        // A file-scope function pointer holds its target in the
        // program's global table - the initializer is a constant value
        // - and not in an instruction, so the reader of the program's
        // function-pointer targets never saw the binding.  R416 reads
        // it there.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-file-scope-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r416_fp = &system;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  read(0, buf, 64); r416_fp(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the pointer holds the
        //    address of a target that is not a sink ──
        // The pair is the other half: the same program with a
        // different target, and the target is what says whether
        // the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-file-scope-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r416_fp = &safe;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  read(0, buf, 64); r416_fp(buf); }\n")
                .build());

        // ── CWE-78: the sink is reached through a FILE-SCOPE
        //    function pointer of the DIRECT declarator form ──
        // The front end registered that global but emitted no value
        // for it, so the binding the pointer holds was not in the
        // program.  R417 keeps the initializer in the global's record.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-direct-file-scope-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "int (*r417_fp)(const char *) = &system;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  read(0, buf, 64); r417_fp(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the pointer holds the
        //    address of a target that is not a sink ──
        // The pair is the other half: the same program with a
        // different target, and the target is what says whether
        // the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-addr-direct-file-scope-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "int (*r417_fp)(const char *) = &safe;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  read(0, buf, 64); r417_fp(buf); }\n")
                .build());

        // ── CWE-78: the sink is reached through the COPY of a
        //    function pointer ──
        // The value of a copy is what the source pointer holds, and
        // that is not one of the shapes the reader of the program's
        // function-pointer targets knew - a string constant, the
        // address of a function, a variable that names a function.
        // So the copy was not a binding, and the call through it
        // reached no sink.
        out.add(MiniCase.builder("c78-taint-funcptr-copy-local-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(void) { char buf[64];\n"
                        + "  int (*a)(const char *) = &system;\n"
                        + "  int (*b)(const char *) = a;\n"
                        + "  read(0, buf, 64); b(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the copy holds the address of
        //    a target that is not a sink ──
        // The pair is the other half: the same program with a
        // different target, and the target is what says whether
        // the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-copy-local-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "void f(void) { char buf[64];\n"
                        + "  int (*a)(const char *) = &safe;\n"
                        + "  int (*b)(const char *) = a;\n"
                        + "  read(0, buf, 64); b(buf); }\n")
                .build());

        // ── CWE-78: the sink is reached through the COPY of a
        //    file-scope pointer, in the DIRECT declarator form ──
        // The front end could not read the variable out of a
        // function-typed declarator, so it wrote the NAME of the source
        // down as a string constant - and the reader could not tell that
        // name from the name of a function.  R419 resolves the
        // file-scope variable instead.
        out.add(MiniCase.builder("c78-taint-funcptr-copy-direct-declarator-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "int (*r419_g)(const char *) = &system;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  int (*b)(const char *) = r419_g;\n"
                        + "  read(0, buf, 64); b(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the copy holds the address of
        //    a target that is not a sink ──
        // The pair is the other half: the same program with a
        // different target, and the target is what says whether
        // the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-copy-direct-declarator-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "int (*r419_g)(const char *) = &safe;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  int (*b)(const char *) = r419_g;\n"
                        + "  read(0, buf, 64); b(buf); }\n")
                .build());

        // ── CWE-78: the sink is reached through the COPY of a
        //    FILE-SCOPE pointer ──
        // The initializer of a file-scope object has no instruction to
        // live in, so the front end recorded no value for it at all - and
        // the fact was not in the IR.  R420 records the VARIABLE the copy
        // takes its value from.
        out.add(MiniCase.builder("c78-taint-funcptr-copy-file-scope-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r420_g = &system;\n"
                        + "cmd_fn r420_copy = r420_g;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  read(0, buf, 64); r420_copy(buf); }\n")
                .build());

        // ── CWE-78: the same shape, but the copy holds the address of
        //    a target that is not a sink ──
        // The pair is the other half: the same program with a
        // different target, and the target is what says whether
        // the call reaches a sink.
        out.add(MiniCase.builder("c78-taint-funcptr-copy-file-scope-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "static int safe(const char *cmd) { return 0; }\n"
                        + "typedef int (*cmd_fn)(const char *);\n"
                        + "cmd_fn r420_g = &safe;\n"
                        + "cmd_fn r420_copy = r420_g;\n"
                        + "void f(void) { char buf[64];\n"
                        + "  read(0, buf, 64); r420_copy(buf); }\n")
                .build());

        // ── CWE-78: the taint goes through a sanitized path ─────────
        // The path sanitizer is the only sanitizer family the taint
        // checker knows, so this is the shape where the taint has to be
        // dropped on purpose.  The pair below is the other half: the
        // same program without the sanitizer is reported.
        out.add(MiniCase.builder("c78-taint-sanitized-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern char *realpath(const char *path, char *resolved);\n"
                        + "extern void *fopen(const char *path, const char *mode);\n"
                        + "void f(void) { char raw[64]; char safe[256];\n"
                        + "  read(0, raw, 64); realpath(raw, safe); fopen(safe, \"r\"); }\n")
                .build());

        // ── CWE-78: the same program without the sanitizer ──────────
        out.add(MiniCase.builder("c78-taint-unsanitized-report", "CWE-78", TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into fopen")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern void *fopen(const char *path, const char *mode);\n"
                        + "void f(void) { char raw[64];\n"
                        + "  read(0, raw, 64); fopen(raw, \"r\"); }\n")
                .build());

        // ── CWE-78: the tainted value never reaches the sink ───────
        out.add(MiniCase.builder("c78-taint-unused-quiet", "CWE-78", TaintChecker.class)
                .expect(0)
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); system(\"ls\"); }\n")
                .build());

        // ── CWE-78: the taint rides on a file-scope variable ────────
        // The source call's argument IS the global, so there is no
        // assignment to it - the global is the buffer the source
        // fills.  The reader hands the global straight to the sink.
        out.add(MiniCase.builder("c78-taint-global-arg-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "static char CWE78_R273_probe_shared_buffer_name[64];\n"
                        + "static void run_cmd(void) { system(CWE78_R273_probe_shared_buffer_name); }\n"
                        + "void f(void) { read(0, CWE78_R273_probe_shared_buffer_name, 64); run_cmd(); }\n")
                .build());

        // The writer assigns a tainted local into the global.
        out.add(MiniCase.builder("c78-taint-global-writer-assign-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "static char CWE78_R273_probe_shared_buffer_name[64];\n"
                        + "static void run_cmd(void) { system(CWE78_R273_probe_shared_buffer_name); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "CWE78_R273_probe_shared_buffer_name = buf[0]; run_cmd(); }\n")
                .build());

        // The writer copies a tainted local into the global.
        out.add(MiniCase.builder("c78-taint-global-writer-copy-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "static char CWE78_R273_probe_shared_buffer_name[64];\n"
                        + "static void run_cmd(void) { system(CWE78_R273_probe_shared_buffer_name); }\n"
                        + "void f(void) { char buf[64]; read(0, buf, 64); "
                        + "strcpy(CWE78_R273_probe_shared_buffer_name, buf); run_cmd(); }\n")
                .build());

        // The reader copies the global into a local before the sink.
        // R274: the propagator records the destination under its SSA
        // name, which is the name the sink looks the variable up under.
        out.add(MiniCase.builder("c78-taint-global-reader-copy-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "static char CWE78_R273_probe_shared_buffer_name[64];\n"
                        + "static void run_cmd(void) { char local[64]; "
                        + "strcpy(local, CWE78_R273_probe_shared_buffer_name); system(local); }\n"
                        + "void f(void) { read(0, CWE78_R273_probe_shared_buffer_name, 64); run_cmd(); }\n")
                .build());

        // The reader assigns the global into a local before the sink.
        out.add(MiniCase.builder("c78-taint-global-reader-assign-report", "CWE-78",
                        TaintChecker.class)
                .expect(1)
                .message("Tainted value flows into system")
                .source("extern int read(int fd, void *buf, unsigned long n);\n"
                        + "extern int system(const char *cmd);\n"
                        + "extern char *strcpy(char *d, const char *s);\n"
                        + "static char CWE78_R273_probe_shared_buffer_name[64];\n"
                        + "static void run_cmd(void) { char *local = CWE78_R273_probe_shared_buffer_name; "
                        + "system(local); }\n"
                        + "void f(void) { read(0, CWE78_R273_probe_shared_buffer_name, 64); run_cmd(); }\n")
                .build());

        return out;
    }
}
