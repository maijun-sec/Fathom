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

import io.github.maijunsec.fathom.dfa.checkers.quality.BadEqChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.MixedEnumsChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.AssigningInsteadOfComparingChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BadAllocStrlenChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.checkers.taint.FormatStringNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerUnderflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.platform.DangerousFunctionChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.DeadCodeChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.DivideByZeroChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.FreeNonHeapChecker;
import io.github.maijunsec.fathom.dfa.checkers.crypto.HardcodedCredentialChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.InfiniteLoopChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.LoopBoundArrayAccessChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.MemoryLeakChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.NoEffectChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.ReturnStackAddressChecker;
import io.github.maijunsec.fathom.dfa.checkers.platform.SignalHandlerErrnoChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.SizeofMismatchChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker;
import io.github.maijunsec.fathom.dfa.checkers.resource.UncheckedReturnChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnreachableChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UnusedValueChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.UseAfterFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.quality.UselessCallChecker;
import io.github.maijunsec.fathom.dfa.checkers.crypto.WeakCryptoChecker;

/**
 * The per-rule cases: two snippets per rule, one that has to be caught
 * and one that has to stay quiet.
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like. Where the two differ,
 * the case says so:</p>
 *
 * <ul>
 *   <li>{@link MiniCase.Verdict#KNOWN_GAP} &mdash; the engine is silent
 *       on a snippet the rule has to catch. No triggering shape has been
 *       found yet for those rules.</li>
 *   <li>{@link MiniCase.Verdict#KNOWN_FALSE_POSITIVE} &mdash; the engine
 *       fires on a snippet the rule must not touch.</li>
 * </ul>
 *
 * <p>Writing the gaps down as assertions is the point: a gap that is
 * written down can be closed, and the day it is closed the suite says
 * so instead of the gap being rediscovered from the corpus.</p>
 */
public final class RuleMiniCases {

    private RuleMiniCases() {}

    /** The per-rule cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── CWE-481: assignment used as if-condition ──────────────
        out.add(MiniCase.one("c481-report", "CWE-481",
                AssigningInsteadOfComparingChecker.class,
                "void f(int a, int b) { int c; if (c = a) { b = 1; } }\n",
                "Assignment used as if-condition"));
        out.add(MiniCase.quiet("c481-quiet", "CWE-481",
                AssigningInsteadOfComparingChecker.class,
                "void f(int a, int b) { int c; if (c == a) { b = 1; } }\n"));

        // ── CWE-131: allocation size off by one ────────────────────
        out.add(MiniCase.one("c131-report", "CWE-131",
                BadAllocStrlenChecker.class,
                "extern char *malloc(unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "void f(const char *s) { char *p = malloc(strlen(s + 1)); }\n",
                "Allocation size is strlen(p+1)"));
        out.add(MiniCase.quiet("c131-quiet", "CWE-131",
                BadAllocStrlenChecker.class,
                "extern char *malloc(unsigned long n);\n"
                + "void f(void) { char *p = malloc(16); }\n"));

        // ── CWE-119: buffer error ──────────────────────────────────
        // The quiet snippet uses a buffer that is large enough, and the
        // checker still fires: the size of the destination does not
        // reach the verdict. Known false positive.
        out.add(MiniCase.one("c119-report", "CWE-119",
                BufferBoundsNarrowChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "void f(const char *s) { char buf[10]; strcpy(buf, s); }\n",
                "Buffer error"));
        out.add(MiniCase.falsePositive("c119-quiet", "CWE-119",
                BufferBoundsNarrowChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "void f(const char *s) { char buf[100]; strcpy(buf, s); }\n", 1));

        // ── CWE-125: out-of-bounds read ────────────────────────────
        out.add(MiniCase.two("c125-report", "CWE-125",
                OutOfBoundsReadNarrowChecker.class,
                "extern int getIndex(void);\n"
                + "void f(void) { int arr[10]; int i = getIndex(); int x = arr[i]; }\n",
                "Out-of-bounds read"));
        out.add(MiniCase.quiet("c125-quiet", "CWE-125",
                OutOfBoundsReadNarrowChecker.class,
                "void f(void) { int arr[10]; int x = arr[0]; }\n"));

        // ── CWE-134: format string ─────────────────────────────────
        out.add(MiniCase.one("c134-report", "CWE-134",
                FormatStringNarrowChecker.class,
                "extern int printf(const char *fmt, ...);\n"
                + "extern char *getStr(void);\n"
                + "void f(void) { printf(getStr()); }\n",
                "Format string"));
        out.add(MiniCase.quiet("c134-quiet", "CWE-134",
                FormatStringNarrowChecker.class,
                "extern int printf(const char *fmt, ...);\n"
                + "void f(void) { printf(\"hello\"); }\n"));

        // ── CWE-190: integer overflow ──────────────────────────────
        out.add(MiniCase.one("c190-report", "CWE-190",
                IntegerOverflowNarrowChecker.class,
                "extern int getInt(void);\n"
                + "void f(void) { int a = getInt(); int b = a + 1; }\n",
                "Integer overflow"));
        out.add(MiniCase.quiet("c190-quiet", "CWE-190",
                IntegerOverflowNarrowChecker.class,
                "void f(void) { int a = 1; int b = a + 1; }\n"));

        // ── CWE-191: integer underflow ─────────────────────────────
        // No triggering shape found: the subtraction of an unknown
        // unsigned value stays silent.
        out.add(MiniCase.gap("c191-report", "CWE-191",
                IntegerUnderflowNarrowChecker.class,
                "extern unsigned int getU(void);\n"
                + "void f(void) { unsigned int a = getU(); unsigned int b = a - 1; }\n"));
        out.add(MiniCase.quiet("c191-quiet", "CWE-191",
                IntegerUnderflowNarrowChecker.class,
                "void f(void) { unsigned int a = 4; unsigned int b = a - 1; }\n"));

        // ── CWE-401 (narrow): memory leak ─────────────────────────
        out.add(MiniCase.one("c401narrow-report", "CWE-401",
                MemoryLeakNarrowChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern int getFlag(void);\n"
                + "void f(void) { char *p = malloc(10); if (getFlag()) { return; } }\n",
                "Memory leak"));
        out.add(MiniCase.quiet("c401narrow-quiet", "CWE-401",
                MemoryLeakNarrowChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); }\n"));

        // ── CWE-415 (narrow): double free ──────────────────────────
        out.add(MiniCase.one("c415narrow-report", "CWE-415",
                DoubleFreeNarrowChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); free(p); }\n",
                "Double free of p"));
        out.add(MiniCase.quiet("c415narrow-quiet", "CWE-415",
                DoubleFreeNarrowChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void f(void) { char *p = malloc(10); char *q = malloc(10); "
                + "free(p); free(q); }\n"));

        // ── CWE-416 (narrow): use after free ───────────────────────
        // No triggering shape found for the narrow checker; the wide
        // one below does fire.
        out.add(MiniCase.gap("c416narrow-report", "CWE-416",
                UseAfterFreeNarrowChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "extern void use(char *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); use(p); }\n"));
        out.add(MiniCase.quiet("c416narrow-quiet", "CWE-416",
                UseAfterFreeNarrowChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "extern void use(char *p);\n"
                + "void f(void) { char *p = malloc(10); use(p); free(p); }\n"));

        // ── CWE-476 (narrow): null pointer dereference ─────────────
        // No triggering shape found: a literal null is not turned into
        // a null pointer fact.
        out.add(MiniCase.gap("c476narrow-report", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                "void f(void) { int *p = 0; *p = 1; }\n"));
        out.add(MiniCase.quiet("c476narrow-quiet", "CWE-476",
                NullPointerDereferenceNarrowChecker.class,
                "void f(void) { int x = 1; int *p = &x; *p = 1; }\n"));

        // ── CWE-787: out-of-bounds write ───────────────────────────
        out.add(MiniCase.two("c787-report", "CWE-787",
                OutOfBoundsWriteNarrowChecker.class,
                "extern int getIndex(void);\n"
                + "void f(void) { int arr[10]; int i = getIndex(); arr[i] = 1; }\n",
                "Out-of-bounds write"));
        out.add(MiniCase.quiet("c787-quiet", "CWE-787",
                OutOfBoundsWriteNarrowChecker.class,
                "void f(void) { int arr[10]; arr[0] = 1; }\n"));

        // ── CWE-242: use of a dangerous function ───────────────────
        out.add(MiniCase.one("c242-report", "CWE-242",
                DangerousFunctionChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "void f(char *d, const char *s) { strcpy(d, s); }\n",
                "Use of dangerous function: strcpy"));
        out.add(MiniCase.quiet("c242-quiet", "CWE-242",
                DangerousFunctionChecker.class,
                "extern int puts(const char *s);\n"
                + "void f(void) { puts(\"hello\"); }\n"));

        // ── CWE-561: dead code ─────────────────────────────────────
        // No triggering shape found for the dead-code checker; the
        // unreachable-code checker below does fire.
        out.add(MiniCase.gap("c561dead-report", "CWE-561",
                DeadCodeChecker.class,
                "void f(void) { return; int x = 1; x = x + 1; }\n"));
        out.add(MiniCase.quiet("c561dead-quiet", "CWE-561",
                DeadCodeChecker.class,
                "void f(void) { int x = 1; x = x + 1; }\n"));

        // ── CWE-369: divide by zero ────────────────────────────────
        out.add(MiniCase.one("c369-report", "CWE-369",
                DivideByZeroChecker.class,
                "void f(void) { int z = 0; int y = 10 / z; }\n",
                "Division by potentially zero value"));
        out.add(MiniCase.quiet("c369-quiet", "CWE-369",
                DivideByZeroChecker.class,
                "void f(void) { int z = 2; int y = 10 / z; }\n"));

        // ── CWE-415: double free (wide) ────────────────────────────
        out.add(MiniCase.one("c415-report", "CWE-415",
                DoubleFreeChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); free(p); }\n",
                "FreeSink reached Freed"));
        out.add(MiniCase.quiet("c415-quiet", "CWE-415",
                DoubleFreeChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); }\n"));

        // ── CWE-590: free of a non-heap pointer ────────────────────
        // No triggering shape found: the address of a local is not
        // told apart from the address of a heap block.
        out.add(MiniCase.gap("c590-report", "CWE-590",
                FreeNonHeapChecker.class,
                "extern void free(void *p);\n"
                + "void f(void) { int x; free(&x); }\n"));
        out.add(MiniCase.quiet("c590-quiet", "CWE-590",
                FreeNonHeapChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); }\n"));

        // ── CWE-798: hardcoded credential ──────────────────────────
        out.add(MiniCase.one("c798-report", "CWE-798",
                HardcodedCredentialChecker.class,
                "void f(void) { char *password = \"hunter2\"; }\n",
                "Hardcoded credential assigned to password"));
        out.add(MiniCase.quiet("c798-quiet", "CWE-798",
                HardcodedCredentialChecker.class,
                "void f(void) { char *name = \"alice\"; }\n"));

        // ── CWE-835: infinite loop ─────────────────────────────────
        out.add(MiniCase.two("c835-report", "CWE-835",
                InfiniteLoopChecker.class,
                "void f(void) { while (1) { } }\n",
                "Infinite loop"));
        out.add(MiniCase.quiet("c835-quiet", "CWE-835",
                InfiniteLoopChecker.class,
                "void f(int n) { while (n > 0) { n = n - 1; } }\n"));

        // ── CWE-190 (solver): integer overflow through Z3 ──────────
        // No triggering shape found: the solver-backed checker stays
        // silent on an unbounded index.
        out.add(MiniCase.gap("c190z3-report", "CWE-190",
                IntegerOverflowChecker.class,
                "extern int getInt(void);\n"
                + "extern int getSize(void);\n"
                + "void f(void) { int a = getInt(); int n = getSize(); "
                + "int arr[10]; arr[n] = a; }\n"));
        out.add(MiniCase.quiet("c190z3-quiet", "CWE-190",
                IntegerOverflowChecker.class,
                "void f(void) { int a = 1; int n = 2; int arr[10]; arr[n] = a; }\n"));

        // ── CWE-121: array access with a loop induction variable ──
        // The quiet snippet loops to five over a ten element array and
        // is still flagged: the bound is not compared with the size.
        // Known false positive.
        out.add(MiniCase.one("c121loop-report", "CWE-121",
                LoopBoundArrayAccessChecker.class,
                "void f(void) { int arr[10]; for (int i = 0; i < 10; i++) { arr[i] = 1; } }\n",
                "Array access uses loop induction variable"));
        out.add(MiniCase.falsePositive("c121loop-quiet", "CWE-121",
                LoopBoundArrayAccessChecker.class,
                "void f(void) { int arr[10]; for (int i = 0; i < 5; i++) { arr[i] = 1; } }\n", 1));

        // ── CWE-401: memory leak (wide) ────────────────────────────
        out.add(MiniCase.two("c401-report", "CWE-401",
                MemoryLeakChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "void f(void) { char *p = malloc(10); }\n",
                "never freed"));
        out.add(MiniCase.quiet("c401-quiet", "CWE-401",
                MemoryLeakChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); }\n"));

        // ── CWE-561: assignment with no effect ─────────────────────
        out.add(MiniCase.one("c561noeffect-report", "CWE-561",
                NoEffectChecker.class,
                "void f(void) { int x = 1; x = x; }\n",
                "self-assignment has no effect"));
        out.add(MiniCase.quiet("c561noeffect-quiet", "CWE-561",
                NoEffectChecker.class,
                "void f(void) { int x = 1; x = x + 1; }\n"));

        // ── CWE-476: null pointer dereference (wide) ───────────────
        // No triggering shape found: a pointer of unknown provenance is
        // not treated as possibly null.
        out.add(MiniCase.gap("c476-report", "CWE-476",
                NullPtrDereferenceChecker.class,
                "extern int getPtr(void);\n"
                + "void f(void) { int *p = (int *)getPtr(); *p = 1; }\n"));
        out.add(MiniCase.quiet("c476-quiet", "CWE-476",
                NullPtrDereferenceChecker.class,
                "void f(void) { int x = 1; int *p = &x; *p = 1; }\n"));

        // ── CWE-476: the COPY of a FILE-SCOPE pointer ─────────────
        // A file-scope pointer initialised from another one holds what
        // that pointer holds, and points at what it points at - so the
        // copy of a pointer to the null pointer is a null pointer too.
        out.add(MiniCase.one("c476-globalcopy-report", "CWE-476",
                NullPtrDereferenceChecker.class,
                "static char *c476_g_null = 0;\n"
                + "static char **c476_g_pp = &c476_g_null;\n"
                + "static char **c476_g_copy = c476_g_pp;\n"
                + "void f(void) {\n"
                + "  char **q = c476_g_copy;\n"
                + "  char *p = *q;\n"
                + "  *p = 1;\n"
                + "}\n"));
        out.add(MiniCase.quiet("c476-globalcopy-quiet", "CWE-476",
                NullPtrDereferenceChecker.class,
                "static char *c476_g_real = \"abc\";\n"
                + "static char **c476_g_pp = &c476_g_real;\n"
                + "static char **c476_g_copy = c476_g_pp;\n"
                + "void f(void) {\n"
                + "  char **q = c476_g_copy;\n"
                + "  char *p = *q;\n"
                + "  *p = 1;\n"
                + "}\n"));

        // ── CWE-476: the SLOT of a FILE-SCOPE pointer ───────────────
        // A file-scope pointer whose slot holds the null pointer holds
        // it wherever the program is, so the copy of it is the null
        // pointer too - and the simplest null dereference in C was
        // silent.
        out.add(MiniCase.one("c476-globalslot-report", "CWE-476",
                NullPtrDereferenceChecker.class,
                "static char *c476_g_null = 0;\n"
                + "void f(void) {\n"
                + "  char *p = c476_g_null;\n"
                + "  *p = 1;\n"
                + "}\n"));
        out.add(MiniCase.quiet("c476-globalslot-quiet", "CWE-476",
                NullPtrDereferenceChecker.class,
                "static char *c476_g_real = \"abc\";\n"
                + "void f(void) {\n"
                + "  char *p = c476_g_real;\n"
                + "  *p = 1;\n"
                + "}\n"));

        // ── CWE-119: the LENGTH of a cross-procedural copy ────────
        // The callee says how many bytes it writes into each of its
        // formal parameters, and the caller compares that with the
        // size of the buffer it passes.  The callee could only say it
        // for a copy whose size is an ARGUMENT - a copy of a STRING
        // has no length argument, and the length is the length of the
        // source, which the callee knows and the caller does not.
        out.add(MiniCase.one("c119-crossprocstrlen-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "extern void *memset(void *d, int c, unsigned long n);\n"
                + "static void fill(char *buf) {\n"
                + "  char src[100];\n"
                + "  memset(src, 'C', 99);\n"
                + "  src[99] = '\\0';\n"
                + "  strcpy(buf, src);\n"
                + "}\n"
                + "void f(void) {\n"
                + "  char buf[10];\n"
                + "  fill(buf);\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-crossprocstrlen-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "extern void *memset(void *d, int c, unsigned long n);\n"
                + "static void fill(char *buf) {\n"
                + "  char src[100];\n"
                + "  memset(src, 'C', 99);\n"
                + "  src[99] = '\\0';\n"
                + "  strcpy(buf, src);\n"
                + "}\n"
                + "void f(void) {\n"
                + "  char buf[200];\n"
                + "  fill(buf);\n"
                + "}\n"));
        // ── CWE-119: the SIZE of a copy that is the LENGTH ────────
        // The size of a copy is written as `strlen(src)` - a call,
        // and the value of a call is not something the string-length
        // walk knew: the walk stopped at the call, so the size stayed
        // unknown and the copy that overflowed the buffer was silent.
        // The size here is SCALED, the shape the corpus writes.
        out.add(MiniCase.one("c119-strlensize-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *memset(void *d, int c, unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "void f(void) {\n"
                + "  char data[100];\n"
                + "  memset(data, 'A', 99);\n"
                + "  data[99] = '\\0';\n"
                + "  char dest[50] = \"\";\n"
                + "  memcpy(dest, data, strlen(data) * sizeof(char));\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-strlensize-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *memset(void *d, int c, unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "void f(void) {\n"
                + "  char data[100];\n"
                + "  memset(data, 'A', 49);\n"
                + "  data[49] = '\\0';\n"
                + "  char dest[50] = \"\";\n"
                + "  memcpy(dest, data, strlen(data) * sizeof(char));\n"
                + "}\n"));
        // ── CWE-119: the length of an ALLOCATED buffer ─────────────
        // The size of a copy is the length of the buffer it copies,
        // and the length of an allocated buffer is the size of the
        // allocation.  The walk has to reach the allocation THROUGH a
        // call result - and the cycle guard, which counted the base
        // name, called the second call result of the function a repeat
        // and stopped the walk one call short of it.
        out.add(MiniCase.one("c119-allocabuffer-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strncat(char *d, const char *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "extern void *alloca(unsigned long n);\n"
                + "void f(void) {\n"
                + "  char *data = (char *)alloca(100);\n"
                + "  char dest[50] = \"\";\n"
                + "  strncat(dest, data, strlen(data));\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-allocabuffer-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strncat(char *d, const char *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "extern void *alloca(unsigned long n);\n"
                + "void f(void) {\n"
                + "  char *data = (char *)alloca(40);\n"
                + "  char dest[50] = \"\";\n"
                + "  strncat(dest, data, strlen(data));\n"
                + "}\n"));
        // ── CWE-119: the element COUNT of an allocated WIDE buffer ─────
        // An allocation says how many BYTES it hands out, and a wide length
        // is measured in ELEMENTS: a hundred wide characters are four
        // hundred bytes.  The byte count of a wide buffer is not its
        // character count, so the tracker had to divide - and the element
        // size is what the CAST says.
        out.add(MiniCase.one("c119-wideallocbuffer-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern wchar_t *wcsncat(wchar_t *d, const wchar_t *s, unsigned long n);\n"
                + "extern unsigned long wcslen(const wchar_t *s);\n"
                + "extern void *alloca(unsigned long n);\n"
                + "void f(void) {\n"
                + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                + "  wchar_t dest[50] = L\"\";\n"
                + "  wcsncat(dest, data, wcslen(data));\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-wideallocbuffer-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern wchar_t *wcsncat(wchar_t *d, const wchar_t *s, unsigned long n);\n"
                + "extern unsigned long wcslen(const wchar_t *s);\n"
                + "extern void *alloca(unsigned long n);\n"
                + "void f(void) {\n"
                + "  wchar_t *data = (wchar_t *)alloca(40 * sizeof(wchar_t));\n"
                + "  wchar_t dest[50] = L\"\";\n"
                + "  wcsncat(dest, data, wcslen(data));\n"
                + "}\n"));
        // ── CWE-119: the SIZE a PRINTF carries ────────────────────────
        // A printf writes into its first argument AT MOST the size its
        // second argument carries - so the size argument is the program's
        // own statement of how much the call is about to write, and when
        // that statement is larger than what the destination holds, the
        // call writes past the end of the buffer.  The whole family was
        // silent: the checker only ever looked at the copy families, and
        // a printf is not a copy.
        out.add(MiniCase.one("c119-printfcapacity-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *alloca(unsigned long n);\n"
                + "extern void *memset(void *d, int c, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "extern int snprintf(char *str, unsigned long size,"
                + " const char *format, ...);\n"
                + "void f(void) {\n"
                + "  char *data = (char *)alloca(100);\n"
                + "  memset(data, 'A', 99);\n"
                + "  data[99] = '\\0';\n"
                + "  char dest[50] = \"\";\n"
                + "  snprintf(dest, strlen(data), \"%s\", data);\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-printfcapacity-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *alloca(unsigned long n);\n"
                + "extern void *memset(void *d, int c, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "extern int snprintf(char *str, unsigned long size,"
                + " const char *format, ...);\n"
                + "void f(void) {\n"
                + "  char *data = (char *)alloca(100);\n"
                + "  memset(data, 'A', 49);\n"
                + "  data[49] = '\\0';\n"
                + "  char dest[50] = \"\";\n"
                + "  snprintf(dest, strlen(data), \"%s\", data);\n"
                + "}\n"));
        // ── CWE-119: the LENGTH that travels through a file-scope pointer
        // A string length is a fact about a BUFFER, and a buffer behind a
        // file-scope pointer was filled in another function - so the
        // length has to travel with the pointer.  The reader of a length
        // reads the body of one function, and the length did not travel:
        // the whole family of the corpus that hands its data over through
        // a file-scope variable was silent because of it.
        out.add(MiniCase.one("c119-globallength-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *alloca(unsigned long n);\n"
                + "extern void *memset(void *d, int c, unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "static char *r428_global;\n"
                + "static void r428_sink(void) {\n"
                + "  char *data = r428_global;\n"
                + "  char dest[50] = \"\";\n"
                + "  memcpy(dest, data, strlen(data));\n"
                + "}\n"
                + "void f(void) {\n"
                + "  char *data = (char *)alloca(100);\n"
                + "  memset(data, 'A', 99);\n"
                + "  data[99] = '\\0';\n"
                + "  r428_global = data;\n"
                + "  r428_sink();\n"
                + "}\n"));
        // -- CWE-119: the WIDE CHARACTER LITERAL of a file with a macro --
        // A file that defines a macro goes through the textual expander,
        // and the expander used to split `L'A'` into the identifier `L` and
        // the character literal `'A'`.  The reconstruct step put a space
        // between them, CDT produced a problem statement, and the whole
        // statement - the fill that establishes the length - was dropped
        // from the IR.  The engine was left with the CAPACITY of the
        // buffer, so the good side of the corpus family was reported.
        out.add(MiniCase.one("c119-wideliteral-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *alloca(unsigned long n);\n"
                + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long wcslen(const wchar_t *s);\n"
                + "#define SNPRINTF snprintf\n"
                + "static wchar_t *r429_global;\n"
                + "static void r429_sink(void) {\n"
                + "  wchar_t *data = r429_global;\n"
                + "  wchar_t dest[50] = L\"\";\n"
                + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                + "}\n"
                + "void f(void) {\n"
                + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                + "  wmemset(data, L'A', 99);\n"
                + "  data[99] = L'\\0';\n"
                + "  r429_global = data;\n"
                + "  r429_sink();\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-wideliteral-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *alloca(unsigned long n);\n"
                + "extern wchar_t *wmemset(wchar_t *d, wchar_t c, unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long wcslen(const wchar_t *s);\n"
                + "#define SNPRINTF snprintf\n"
                + "static wchar_t *r429_global;\n"
                + "static void r429_sink(void) {\n"
                + "  wchar_t *data = r429_global;\n"
                + "  wchar_t dest[50] = L\"\";\n"
                + "  memcpy(dest, data, wcslen(data) * sizeof(wchar_t));\n"
                + "}\n"
                + "void f(void) {\n"
                + "  wchar_t *data = (wchar_t *)alloca(100 * sizeof(wchar_t));\n"
                + "  wmemset(data, L'A', 49);\n"
                + "  data[49] = L'\\0';\n"
                + "  r429_global = data;\n"
                + "  r429_sink();\n"
                + "}\n"));
        // -- CWE-119: the copy size is a LENGTH plus a CONSTANT --
        // The canonical off-by-one idiom writes the size of a copy as the
        // length of the source plus one - the extra byte is the
        // terminator.  The length was a fact the engine already had; the
        // addition was not, so the size of such a copy was unknown and
        // the overflow - one byte past the end of the destination - was
        // never reported.
        out.add(MiniCase.one("c119-strlenplusone-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern unsigned long strlen(const char *s);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void f(void) {\n"
                + "  char dest[10];\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  memcpy(dest, source, strlen(source) + 1);\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-strlenplusone-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern unsigned long strlen(const char *s);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void f(void) {\n"
                + "  char dest[11];\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  memcpy(dest, source, strlen(source) + 1);\n"
                + "}\n"));
        // -- CWE-119: the CAPACITY of a buffer behind a file-scope pointer --
        // The reader of a capacity reads the body of ONE function, so a
        // destination that was allocated in ANOTHER function had no size
        // where the copy happens - and the copy was measured against
        // nothing.  The capacity has to travel with the pointer.
        out.add(MiniCase.one("c119-filescopecapacity-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "static char * r431_g;\n"
                + "static void r431_sink(void) {\n"
                + "  char * data = r431_g;\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  strcpy(data, source);\n"
                + "}\n"
                + "void r431_writer(void) {\n"
                + "  char buf[10];\n"
                + "  r431_g = buf;\n"
                + "  r431_sink();\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-filescopecapacity-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "static char * r431_g;\n"
                + "static void r431_sink(void) {\n"
                + "  char * data = r431_g;\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  strcpy(data, source);\n"
                + "}\n"
                + "void r431_writer(void) {\n"
                + "  char buf[11];\n"
                + "  r431_g = buf;\n"
                + "  r431_sink();\n"
                + "}\n"));
        // -- CWE-119: the statement about a formal parameter that is
        //    HANDED ON --
        // The statement a callee makes about its own formal parameters
        // stops at the callee: a helper that forwards its parameter to
        // another helper says nothing about it, so the caller cannot tell
        // that the buffer it hands over is too small.
        out.add(MiniCase.one("c119-formalcapacity-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "static void r432_sink(char * data) {\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  strcpy(data, source);\n"
                + "}\n"
                + "static void r432_mid(char * data) {\n"
                + "  r432_sink(data);\n"
                + "}\n"
                + "void r432_writer(void) {\n"
                + "  char buf[10];\n"
                + "  r432_mid(buf);\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-formalcapacity-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern char *strcpy(char *d, const char *s);\n"
                + "static void r432_sink(char * data) {\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  strcpy(data, source);\n"
                + "}\n"
                + "static void r432_mid(char * data) {\n"
                + "  r432_sink(data);\n"
                + "}\n"
                + "void r432_writer(void) {\n"
                + "  char buf[11];\n"
                + "  r432_mid(buf);\n"
                + "}\n"));
        // -- CWE-119: the WIDE string - its length and the unit of the
        //    statement --
        // The value of a string literal is its SOURCE TEXT: for a wide
        // literal the whole spelling ("L\"...\""), so the length the
        // reader derives from it is the length of the TEXT.  The TYPE of
        // the literal is the array of its characters, and it says how long
        // the string is and how wide it is.  And the statement of a wide
        // copy counts ELEMENTS while the capacity counts BYTES.
        out.add(MiniCase.one("c119-widelength-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern wchar_t *wcscpy(wchar_t *d, const wchar_t *s);\n"
                + "static void r433_sink(wchar_t * data) {\n"
                + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                + "  wcscpy(data, source);\n"
                + "}\n"
                + "static void r433_mid(wchar_t * data) {\n"
                + "  r433_sink(data);\n"
                + "}\n"
                + "void r433_writer(void) {\n"
                + "  wchar_t buf[10];\n"
                + "  r433_mid(buf);\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-widelength-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern wchar_t *wcscpy(wchar_t *d, const wchar_t *s);\n"
                + "static void r433_sink(wchar_t * data) {\n"
                + "  wchar_t source[11] = L\"AAAAAAAAAA\";\n"
                + "  wcscpy(data, source);\n"
                + "}\n"
                + "static void r433_mid(wchar_t * data) {\n"
                + "  r433_sink(data);\n"
                + "}\n"
                + "void r433_writer(void) {\n"
                + "  wchar_t buf[11];\n"
                + "  r433_mid(buf);\n"
                + "}\n"));
        // -- CWE-119: the size of a copy that is written as a LENGTH --
        // The corpus writes the size of its copies as the length of the
        // source, with or without the terminator:
        //   memcpy(dst, src, (strlen(src) + 1) * sizeof(char));
        // The length is a fact the program has - the string bound tracker
        // holds it - so the size is known too, as an upper bound.  The
        // side that makes the statement about a formal parameter used to
        // ask only the constant facts, and a length is not a constant: the
        // helper said nothing and the caller had nothing to compare.
        out.add(MiniCase.one("c119-symbolicsize-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "static void r434_sink(char * data) {\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  memcpy(data, source, (strlen(source) + 1) * sizeof(char));\n"
                + "}\n"
                + "static void r434_mid(char * data) {\n"
                + "  r434_sink(data);\n"
                + "}\n"
                + "void r434_writer(void) {\n"
                + "  char buf[10];\n"
                + "  r434_mid(buf);\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-symbolicsize-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "static void r434_sink(char * data) {\n"
                + "  char source[11] = \"AAAAAAAAAA\";\n"
                + "  memcpy(data, source, (strlen(source) + 1) * sizeof(char));\n"
                + "}\n"
                + "static void r434_mid(char * data) {\n"
                + "  r434_sink(data);\n"
                + "}\n"
                + "void r434_writer(void) {\n"
                + "  char buf[11];\n"
                + "  r434_mid(buf);\n"
                + "}\n"));
        // -- CWE-119: the pointer that starts BEFORE the buffer it names --
        // The corpus moves the pointer before the buffer it came from:
        //   data = dataBuffer - 8;
        // The pointer then names a region that is eight bytes SHORTER than
        // the allocation, and the helper writes into that region.  The copy
        // at the call site has known the offset since R49/R367; the copy
        // inside a helper did not, so the caller compared the write with
        // the size of the ALLOCATION and the family was silent.
        out.add(MiniCase.one("c119-underwrite-report", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern void *memset(void *s, int c, unsigned long n);\n"
                + "static void r435_sink(char * data) {\n"
                + "  char source[20];\n"
                + "  memset(source, 'C', 19);\n"
                + "  source[19] = '\\0';\n"
                + "  memcpy(data, source, 20);\n"
                + "}\n"
                + "void r435_writer(void) {\n"
                + "  char dataBuffer[20];\n"
                + "  memset(dataBuffer, 'A', 19);\n"
                + "  dataBuffer[19] = '\\0';\n"
                + "  {\n"
                + "    char * data = dataBuffer - 4;\n"
                + "    r435_sink(data);\n"
                + "  }\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-underwrite-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern void *memset(void *s, int c, unsigned long n);\n"
                + "static void r435_sink(char * data) {\n"
                + "  char source[20];\n"
                + "  memset(source, 'C', 19);\n"
                + "  source[19] = '\\0';\n"
                + "  memcpy(data, source, 20);\n"
                + "}\n"
                + "void r435_writer(void) {\n"
                + "  char dataBuffer[20];\n"
                + "  memset(dataBuffer, 'A', 19);\n"
                + "  dataBuffer[19] = '\\0';\n"
                + "  {\n"
                + "    char * data = dataBuffer;\n"
                + "    r435_sink(data);\n"
                + "  }\n"
                + "}\n"));
        out.add(MiniCase.quiet("c119-globallength-quiet", "CWE-119",
                OutOfBoundsChecker.class,
                "extern void *alloca(unsigned long n);\n"
                + "extern void *memset(void *d, int c, unsigned long n);\n"
                + "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "extern unsigned long strlen(const char *s);\n"
                + "static char *r428_global;\n"
                + "static void r428_sink(void) {\n"
                + "  char *data = r428_global;\n"
                + "  char dest[50] = \"\";\n"
                + "  memcpy(dest, data, strlen(data));\n"
                + "}\n"
                + "void f(void) {\n"
                + "  char *data = (char *)alloca(100);\n"
                + "  memset(data, 'A', 49);\n"
                + "  data[49] = '\\0';\n"
                + "  r428_global = data;\n"
                + "  r428_sink();\n"
                + "}\n"));
        // ── CWE-562: return of a stack address ─────────────────────
        // The quiet snippet returns the address of a global, and the
        // checker calls it a stack address: the storage class of the
        // returned object does not reach the verdict. Known false
        // positive.
        out.add(MiniCase.one("c562-report", "CWE-562",
                ReturnStackAddressChecker.class,
                "int *f(void) { int x = 1; return &x; }\n"
                + "int main() { return 0; }\n",
                "Return of stack variable address"));
        out.add(MiniCase.falsePositive("c562-quiet", "CWE-562",
                ReturnStackAddressChecker.class,
                "int g;\nint *f(void) { return &g; }\nint main() { return 0; }\n", 1));

        // ── CWE-696: errno handling in a signal handler ────────────
        // The quiet snippet does not touch errno at all, and the
        // checker fires anyway: the handler is judged by its name and
        // its registration. Known false positive.
        out.add(MiniCase.one("c696-report", "CWE-696",
                SignalHandlerErrnoChecker.class,
                "extern void (*signal(int sig, void (*func)(int)))(int);\n"
                + "extern int *errno_location(void);\n"
                + "void handler(int sig) { *errno_location() = 1; }\n"
                + "void f(void) { signal(2, handler); }\n",
                "may modify errno without saving it first"));
        out.add(MiniCase.falsePositive("c696-quiet", "CWE-696",
                SignalHandlerErrnoChecker.class,
                "extern void (*signal(int sig, void (*func)(int)))(int);\n"
                + "void handler(int sig) { int x = sig; }\n"
                + "void f(void) { signal(2, handler); }\n", 1));

        // ── CWE-467: sizeof of a pointer instead of its target ─────
        // R330: the two snippets are the RIGHT way round now.  The
        // front end records whether a sizeof was taken on a POINTER
        // type, so `sizeof(p)` - the size of the pointer where the
        // size of the data was meant - is caught, and `sizeof(obj)` -
        // the size of a struct - is not.  The verdict used to be the
        // other way round (a gap and a false positive), and R330 paid
        // both debts.
        out.add(MiniCase.one("c467-report", "CWE-467",
                SizeofMismatchChecker.class,
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void f(void *p) { struct S { int a; } obj; "
                + "memcpy(&obj, p, sizeof(p)); }\n"));
        out.add(MiniCase.quiet("c467-quiet", "CWE-467",
                SizeofMismatchChecker.class,
                "extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                + "void f(void *p) { struct S { int a; } obj; "
                + "memcpy(&obj, p, sizeof(obj)); }\n"));

        // ── CWE-674: unbounded recursion ───────────────────────────
        out.add(MiniCase.one("c674-report", "CWE-674",
                UnboundedRecursionChecker.class,
                "static void helperBad(unsigned level) { helperBad(level + 1); }\n"
                + "void bad(void) { helperBad(1); }\n"
                + "int main() { return 0; }\n",
                "Uncontrolled recursion"));
        out.add(MiniCase.quiet("c674-quiet", "CWE-674",
                UnboundedRecursionChecker.class,
                "static void helperGood(unsigned level) { if (level == 0) { return; } "
                + "helperGood(level - 1); }\n"
                + "void good(void) { helperGood(1); }\n"
                + "int main() { return 0; }\n"));

        // ── CWE-252: unchecked return value ────────────────────────
        // The quiet snippet stores the result in a variable and casts
        // it to void; the checker still fires because the assignment
        // is not read. Known false positive.
        out.add(MiniCase.one("c252-report", "CWE-252",
                UncheckedReturnChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "void f(void) { malloc(10); }\n",
                "Return value of malloc is unchecked"));
        out.add(MiniCase.falsePositive("c252-quiet", "CWE-252",
                UncheckedReturnChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "void f(void) { char *p = malloc(10); (void)p; }\n", 1));

        // ── CWE-457: use of an uninitialized variable ──────────────
        // R447: the shape fires.  A local with automatic storage that the
        // function never gives a value is read before it is written, and
        // the storage duration - not the pointer-ness of the argument - is
        // what says so.
        out.add(MiniCase.one("c457-report", "CWE-457",
                UninitializedReadChecker.class,
                "extern int use(int v);\n"
                + "void f(void) { int x; use(x); }\n"));
        out.add(MiniCase.quiet("c457-quiet", "CWE-457",
                UninitializedReadChecker.class,
                "extern int use(int v);\n"
                + "void f(void) { int x = 1; use(x); }\n"));

        // ── CWE-561: unreachable code ──────────────────────────────
        out.add(MiniCase.one("c561unreach-report", "CWE-561",
                UnreachableChecker.class,
                "void f(void) { return; int x = 1; }\n",
                "Unreachable code"));
        out.add(MiniCase.quiet("c561unreach-quiet", "CWE-561",
                UnreachableChecker.class,
                "void f(void) { int x = 1; }\n"));

        // ── CWE-563: unused value ──────────────────────────────────
        // The quiet snippet casts the value to void, and the checker
        // still reports it: a cast to void is not read as a use.
        // Known false positive.
        out.add(MiniCase.one("c563-report", "CWE-563",
                UnusedValueChecker.class,
                "extern int getInt(void);\n"
                + "void f(void) { int x = getInt(); }\n",
                "Result of this expression is never used"));
        out.add(MiniCase.falsePositive("c563-quiet", "CWE-563",
                UnusedValueChecker.class,
                "extern int getInt(void);\n"
                + "void f(void) { int x = getInt(); (void)x; }\n", 1));

        // ── CWE-416: use after free (wide) ─────────────────────────
        out.add(MiniCase.one("c416-report", "CWE-416",
                UseAfterFreeChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "extern void use(char *p);\n"
                + "void f(void) { char *p = malloc(10); free(p); use(p); }\n",
                "PointerUse reached Freed"));
        out.add(MiniCase.quiet("c416-quiet", "CWE-416",
                UseAfterFreeChecker.class,
                "extern void *malloc(unsigned long n);\n"
                + "extern void free(void *p);\n"
                + "extern void use(char *p);\n"
                + "void f(void) { char *p = malloc(10); use(p); free(p); }\n"));

        // ── CWE-561: call with no effect ───────────────────────────
        out.add(MiniCase.one("c561useless-report", "CWE-561",
                UselessCallChecker.class,
                "extern void free(void *p);\n"
                + "void f(void) { free(0); }\n",
                "free(NULL) is a no-op"));
        out.add(MiniCase.quiet("c561useless-quiet", "CWE-561",
                UselessCallChecker.class,
                "extern void free(void *p);\n"
                + "extern void *malloc(unsigned long n);\n"
                + "void f(void) { char *p = malloc(10); free(p); }\n"));

        // ── CWE-327: weak cryptography ─────────────────────────────
        out.add(MiniCase.one("c327-report", "CWE-327",
                WeakCryptoChecker.class,
                "extern int MD5(const char *d);\n"
                + "void f(const char *s) { int h = MD5(s); }\n",
                "Use of weak crypto / PRNG: MD5"));
        out.add(MiniCase.quiet("c327-quiet", "CWE-327",
                WeakCryptoChecker.class,
                "extern int SHA256(const char *d);\n"
                + "void f(const char *s) { int h = SHA256(s); }\n"));

        // ── CWE-78: tainted command execution ──────────────────────
        out.add(MiniCase.one("c78-report", "CWE-78",
                TaintChecker.class,
                "extern int read(int fd, void *buf, unsigned long n);\n"
                + "extern int system(const char *cmd);\n"
                + "void f(void) { char buf[64]; read(0, buf, 64); system(buf); }\n",
                "Tainted value flows into system"));
        out.add(MiniCase.quiet("c78-quiet", "CWE-78",
                TaintChecker.class,
                "extern int system(const char *cmd);\n"
                + "void f(void) { system(\"ls\"); }\n"));

        // ── mixed enum comparison ──────────────────────────────────
        // No triggering shape found: the enum tags are not compared
        // across two enum types.
        out.add(MiniCase.gap("mixedenum-report", "MISRA-CAST",
                MixedEnumsChecker.class,
                "enum Color { RED, GREEN };\n"
                + "enum Other { BLUE };\n"
                + "void f(enum Color c) { enum Other o = BLUE; if (c == o) { } }\n"));
        out.add(MiniCase.quiet("mixedenum-quiet", "MISRA-CAST",
                MixedEnumsChecker.class,
                "enum Color { RED, GREEN };\n"
                + "void f(enum Color c) { if (c == RED) { } }\n"));

        // ── comparison of unrelated types ───────────────────────────
        // No triggering shape found: the pointer type of the right
        // operand does not reach the comparison.
        out.add(MiniCase.gap("badeq-report", "MISRA-EXPR",
                BadEqChecker.class,
                "void f(int a, char *b) { if (a == b) { } }\n"));
        out.add(MiniCase.quiet("badeq-quiet", "MISRA-EXPR",
                BadEqChecker.class,
                "void f(int a, int b) { if (a == b) { } }\n"));

        return out;
    }
}
