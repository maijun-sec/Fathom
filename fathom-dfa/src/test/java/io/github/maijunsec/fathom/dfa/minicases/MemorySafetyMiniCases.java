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

import io.github.maijunsec.fathom.dfa.checkers.memory.BadAllocStrlenChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.BufferBoundsNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerUnderflowNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.LoopBoundArrayAccessChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;

/**
 * The memory-safety cases: the buffer shapes and the arithmetic shapes
 * that carry a wrong access or a wrong number.
 *
 * <p>The per-rule cases use one local array and one unknown index.  These
 * cases use the shapes that decide whether a rule is useful: a heap
 * buffer, a struct member, a nested array, a constant index, a loop
 * bound, a size that is computed, an arithmetic that is done on the
 * value rather than on a constant.</p>
 *
 * <p>Two of the measurements here are worth reading carefully.  The
 * <em>constant</em> index past the end of the array is reported by the
 * general out-of-bounds checker, and not by the two narrow ones - the
 * narrow ones ask about an index the attacker controls, and a
 * constant is not that question.  And the multiplication overflows are
 * reported, while a shift whose <em>count</em> is out of range and a
 * narrowing conversion are reported as well, once R273 added them.</p>
 *
 * <p>Every expectation in this file is the <em>measured</em> verdict of
 * the engine, not the verdict the rule would like.</p>
 */
public final class MemorySafetyMiniCases {

    private MemorySafetyMiniCases() {}

    /** The memory-safety cases. */
    public static List<MiniCase> all() {
        List<MiniCase> out = new ArrayList<>();

        // ── CWE-125: the read is out of bounds on a heap buffer ─────
        out.add(MiniCase.builder("c125-heap-read-report", "CWE-125",
                        OutOfBoundsReadNarrowChecker.class)
                .expect(2)
                .message("Out-of-bounds read")
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern int getIndex(void);\n"
                        + "void f(void) { char *p = (char *)malloc(10); "
                        + "int i = getIndex(); char c = p[i]; }\n")
                .build());

        // ── CWE-787: the write is out of bounds on a heap buffer ────
        out.add(MiniCase.builder("c787-heap-write-report", "CWE-787",
                        OutOfBoundsWriteNarrowChecker.class)
                .expect(2)
                .message("Out-of-bounds write")
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern int getIndex(void);\n"
                        + "void f(void) { char *p = (char *)malloc(10); "
                        + "int i = getIndex(); p[i] = 1; }\n")
                .build());

        // ── CWE-125: the read is out of bounds inside a struct ──────
        out.add(MiniCase.builder("c125-struct-member-report", "CWE-125",
                        OutOfBoundsReadNarrowChecker.class)
                .expect(2)
                .message("Out-of-bounds read")
                .source("struct holder { char text[8]; int id; };\n"
                        + "extern int getIndex(void);\n"
                        + "void f(struct holder *h) { int i = getIndex(); "
                        + "char c = h->text[i]; }\n")
                .build());

        // ── CWE-121: a constant index past the end of the array ─────
        // R273: this case used to sit under CWE-787 and to assert
        // silence.  That was a wrong reading of the measurement - the
        // general out-of-bounds checker does report the constant index
        // (it compares the constant against the array's size), and the
        // two narrow checkers are silent on a constant because they ask
        // about an index the attacker controls.  The rule that owns
        // the question is CWE-121, so the case moves there.
        out.add(MiniCase.builder("c121-constant-index-report", "CWE-121",
                        OutOfBoundsChecker.class)
                .expect(1)
                .message("ArrayIndex")
                .source("void f(void) { int arr[10]; arr[10] = 1; }\n")
                .build());

        // ── CWE-787: the same constant index, on the narrow checker ─
        // The narrow checker asks about an index the attacker
        // controls.  A constant is not that question, so the silence
        // is the rule's intent and not a gap.  The case is here to
        // keep the two scopes apart.
        out.add(MiniCase.builder("c787-constant-index-out-of-scope", "CWE-787",
                        OutOfBoundsWriteNarrowChecker.class)
                .expect(0)
                .source("void f(void) { int arr[10]; arr[10] = 1; }\n")
                .build());

        // ── CWE-125: a constant index, read, on the narrow checker ──
        out.add(MiniCase.builder("c125-constant-index-out-of-scope", "CWE-125",
                        OutOfBoundsReadNarrowChecker.class)
                .expect(0)
                .source("void f(void) { int arr[10]; int x = arr[10]; }\n")
                .build());

        // ── CWE-125: the read is out of bounds in a nested array ────
        out.add(MiniCase.builder("c125-nested-array-report", "CWE-125",
                        OutOfBoundsReadNarrowChecker.class)
                .expect(2)
                .message("Out-of-bounds read")
                .source("extern int getIndex(void);\n"
                        + "void f(void) { int grid[4][4]; int i = getIndex(); "
                        + "int x = grid[i][i]; }\n")
                .build());

        // ── CWE-121: the loop bound is the array size ───────────────
        out.add(MiniCase.builder("c121-loop-bound-report", "CWE-121",
                        LoopBoundArrayAccessChecker.class)
                .expect(1)
                .message("Array access uses loop induction variable")
                .source("void f(void) { int arr[8]; int i;\n"
                        + "  for (i = 0; i < 8; i++) { arr[i] = i; } }\n")
                .build());

        // ── CWE-131: the allocation reserves exactly the right size ──
        out.add(MiniCase.builder("c131-strlen-quiet", "CWE-131",
                        BadAllocStrlenChecker.class)
                .expect(0)
                .source("extern char *malloc(unsigned long n);\n"
                        + "extern unsigned long strlen(const char *s);\n"
                        + "void f(const char *s) { char *p = malloc(strlen(s) + 1); }\n")
                .build());

        // ── CWE-119: the buffer is filled by an append ──────────────
        out.add(MiniCase.builder("c119-strcat-report", "CWE-119",
                        BufferBoundsNarrowChecker.class)
                .expect(1)
                .message("Buffer error")
                .source("extern char *strcat(char *d, const char *s);\n"
                        + "extern char *getStr(void);\n"
                        + "void f(void) { char buf[64]; strcat(buf, getStr()); }\n")
                .build());

        // ── CWE-119: the buffer is filled by a copy of unknown size ──
        out.add(MiniCase.builder("c119-memcpy-report", "CWE-119",
                        BufferBoundsNarrowChecker.class)
                .expect(1)
                .message("Buffer error")
                .source("extern void *memcpy(void *d, const void *s, unsigned long n);\n"
                        + "extern char *getStr(void);\n"
                        + "extern unsigned long getLen(void);\n"
                        + "void f(void) { char buf[64]; memcpy(buf, getStr(), getLen()); }\n")
                .build());

        // ── CWE-190: the product of two unknown values ──────────────
        out.add(MiniCase.builder("c190-mul-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("Integer overflow")
                .source("extern int getInt(void);\n"
                        + "void f(void) { int a = getInt(); int b = getInt(); "
                        + "int c = a * b; }\n")
                .build());

        // ── CWE-190: the size of an allocation is computed ──────────
        out.add(MiniCase.builder("c190-alloc-size-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("Integer overflow")
                .source("extern void *malloc(unsigned long n);\n"
                        + "extern int getCount(void);\n"
                        + "void f(void) { int n = getCount(); "
                        + "char *p = (char *)malloc(n * 4); }\n")
                .build());

        // ── CWE-190: the shift of an unknown value by a known count ─
        // The engine stays silent, and that is a decision rather than
        // a hole: `x << 3` is the standard "multiply by eight" idiom,
        // and the value it shifts may lose its top bits without the
        // <em>count</em> being wrong.  What R273 added is the count
        // question - see the two cases below.
        out.add(MiniCase.builder("c190-shift-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("extern int getInt(void);\n"
                        + "void f(void) { int a = getInt(); int b = a << 3; }\n")
                .build());

        // ── CWE-190: the shift by a count nobody can bound ───────────
        // The count may be negative or at/over the width of the
        // shifted type, and then the shift is undefined.
        out.add(MiniCase.builder("c190-shift-unknown-count-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("shift count")
                .source("extern int getInt(void);\n"
                        + "void f(void) { int a = getInt(); int b = getInt(); "
                        + "int c = a << b; }\n")
                .build());

        // ── CWE-190: the shift by a count at the width ───────────────
        // A count of 32 on an int is out of range whatever the value
        // being shifted is.
        out.add(MiniCase.builder("c190-shift-count-over-width-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("shift count")
                .source("extern int getInt(void);\n"
                        + "void f(void) { int a = getInt(); int b = a << 32; }\n")
                .build());

        // ── CWE-190: the shift by a count the code has already bound ─
        // `x << (n & 31)` is the bounded form, and the engine keeps
        // quiet on it.
        out.add(MiniCase.builder("c190-shift-masked-count-quiet", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(0)
                .source("extern int getInt(void);\n"
                        + "void f(void) { int a = getInt(); int n = getInt(); "
                        + "int c = a << (n & 31); }\n")
                .build());

        // ── CWE-190: a wide value is narrowed ───────────────────────
        // R273: the conversion into a type that cannot hold the value
        // is now part of the arithmetic the overflow checker looks at.
        out.add(MiniCase.builder("c190-conversion-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("narrowing conversion")
                .source("extern long getLong(void);\n"
                        + "void f(void) { long l = getLong(); short s = (short)l; }\n")
                .build());

        // ── CWE-190: the same value, narrowed without a cast ────────
        // The implicit form is the same question, and the IR spells it
        // as an assignment whose target is the narrow type.
        out.add(MiniCase.builder("c190-conversion-implicit-report", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(1)
                .message("narrowing conversion")
                .source("extern long getLong(void);\n"
                        + "void f(void) { long l = getLong(); short s = l; }\n")
                .build());

        // ── CWE-190: a wide value narrowed into an int ──────────────
        // Quiet by decision: converting <em>into</em> an int is how a
        // programmer says "I know it fits", and the shape is far too
        // common to report.  The target has to be narrower than an int
        // for the rule to fire.
        out.add(MiniCase.builder("c190-conversion-into-int-quiet", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(0)
                .source("extern long getLong(void);\n"
                        + "void f(void) { long l = getLong(); int i = (int)l; }\n")
                .build());

        // ── CWE-190: an unsigned value narrowed ─────────────────────
        // Quiet by decision as well: C defines a conversion into an
        // unsigned type modulo the target's range, so nothing is
        // lost.
        out.add(MiniCase.builder("c190-conversion-unsigned-quiet", "CWE-190",
                        IntegerOverflowNarrowChecker.class)
                .expect(0)
                .source("extern unsigned int getUInt(void);\n"
                        + "void f(void) { unsigned int u = getUInt(); "
                        + "short s = (short)u; }\n")
                .build());

        // ── CWE-191: an unsigned length is decremented ───────────────
        // The engine stays silent, as it does for the one-line shape
        // the per-rule file already pins: an unsigned subtraction of
        // an unknown value is not modelled as an underflow.
        out.add(MiniCase.builder("c191-underflow-report", "CWE-191",
                        IntegerUnderflowNarrowChecker.class)
                .expect(0)
                .verdict(MiniCase.Verdict.KNOWN_GAP)
                .source("extern unsigned int getLen(void);\n"
                        + "void f(void) { unsigned int len = getLen(); "
                        + "unsigned int rest = len - 1; }\n")
                .build());

        return out;
    }
}
