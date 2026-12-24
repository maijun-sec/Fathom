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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.tac.ir;

/**
 * R313: the value of a recorded constant, read in the domain of its
 * type.
 *
 * <p>A constant propagation records the value a variable was
 * <em>assigned</em>, not the value the variable <em>holds</em>. For an
 * unsigned type the two differ: {@code unsigned int length = -2;}
 * stores 4294967294, but the recorded constant is the literal -2.
 * A check that treats -2 as the value of an unsigned variable is
 * wrong, and it is wrong in the direction that hides defects: the
 * wrap-around that turns a length into a huge number is exactly the
 * shape a buffer overflow hides behind.</p>
 *
 * <p>The conversion follows the C rules: reduce the value modulo
 * 2^bits, then read it back as two's complement for a signed type.
 * The result is the mathematical value of the constant in that type.
 * An unknown width ({@code sizeBytes == 0}) or a non-primitive type
 * leaves the value alone.</p>
 *
 * <p>The reader lives here because three places ask the same question
 * - the integer checker, when it checks a range, the buffer checker,
 * when it reads a copy's size, and the front end, when it folds an
 * expression - and two readers of one shape drift apart. The drift
 * shows up as a flow that is silent on one side and reported on the
 * other.</p>
 *
 * <p>R314 moved the reader down into the TAC module, because the front
 * end needs it too and the TAC module is the one both can see.</p>
 */
public final class ConstDomain {

    private ConstDomain() { }

    /** Whether the kind is an unsigned integer kind. */
    public static boolean isUnsigned(TacType.PrimitiveKind kind) {
        if (kind == null) return false;
        switch (kind) {
            case UCHAR:
            case USHORT:
            case UINT:
            case ULONG:
            case ULONGLONG:
                return true;
            default:
                return false;
        }
    }

    /**
     * The value of {@code recorded} in the domain of {@code type}.
     *
     * <p>An unsigned type reads the value modulo 2^bits; a signed type
     * reads it as two's complement. A type the TAC does not know (a
     * pointer, an aggregate, an unknown width) leaves the value
     * alone.</p>
     */
    public static long reinterpret(long recorded, TacType type) {
        if (!(type instanceof TacType.Primitive p)) return recorded;
        int w = p.sizeBytes();
        if (w <= 0 || w >= 8) return recorded;
        int bits = w * 8;
        long mask = (1L << bits) - 1;
        long v = recorded & mask;
        if (!isUnsigned(p.kind()) && (v & (1L << (bits - 1))) != 0) {
            v -= (1L << bits);
        }
        return v;
    }

    /**
     * R314: the value of a folded expression, read in the domain of its
     * result type.
     *
     * <p>Only the unsigned domain is applied.  A signed result that
     * overflowed is undefined behaviour, and folding it to a wrapped
     * value would claim a precision the language does not give.  An
     * unsigned result, on the other hand, has a defined value, and
     * folding it as a signed number is simply wrong: {@code 0u - 1u}
     * is 4294967295, not -1.</p>
     *
     * <p>The value is the bit pattern of the result, so an unsigned
     * 64-bit result keeps the bits of the signed fold - which is what
     * the unsigned reading of those bits says.</p>
     */
    public static long asResultType(long folded, TacType type) {
        if (!(type instanceof TacType.Primitive p)) return folded;
        if (!isUnsigned(p.kind())) return folded;
        return reinterpret(folded, type);
    }

    /**
     * R314: whether a copy's length reaches past a bound.
     *
     * <p>The length of a copy is a {@code size_t} - an unsigned count.
     * A negative value handed to it is converted by the language, and
     * the result is a huge one: {@code int n = -2; memcpy(dst, src,
     * n);} asks for 18446744073709551614 bytes, not for minus two.
     * Reading the length as a signed number is what kept the engine
     * silent on that shape.</p>
     *
     * <p>The length is the <em>bit pattern</em> of the unsigned count,
     * which is what {@link #reinterpret} produces when it reads a
     * value in its own type: converting a signed -2 to an unsigned
     * 64-bit count keeps the bits, and converting an unsigned 32-bit
     * 4294967294 to the same count zero-extends them.</p>
     */
    public static boolean lengthExceeds(long length, long bound) {
        return Long.compareUnsigned(length, bound) > 0;
    }

    /**
     * R314: the length of a copy as the unsigned count reads it.
     */
    public static String lengthText(long length) {
        return Long.toUnsignedString(length);
    }
}
