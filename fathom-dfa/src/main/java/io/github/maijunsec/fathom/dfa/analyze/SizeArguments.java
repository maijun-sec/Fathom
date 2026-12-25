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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.Locale;

/**
 * R427: which argument of a call carries the SIZE of the write, and in what
 * unit that size is counted - the one reader of that shape.
 *
 * <p>Two families of calls bound their write with an argument, and they do
 * not put it in the same place:</p>
 *
 * <pre>
 *   memcpy(dest, src, size);      // the size is the THIRD argument
 *   snprintf(dest, size, fmt, ..) // the size is the SECOND argument
 * </pre>
 *
 * <p>The two answers used to live in two places - the copy family in the
 * out-of-bounds checker, the printf family nowhere at all - and a reader that
 * answers the same question twice is two verdicts.  So the shape lives
 * here, once: the family of the call, the index of its size argument, and
 * the unit that size is counted in.</p>
 *
 * <h3>The unit is not a detail</h3>
 *
 * <p>A copy's size is a count of BYTES - that is what {@code memcpy} takes.
 * A NARROW printf's size is a count of bytes too ({@code snprintf} writes
 * at most that many bytes).  A WIDE printf's size is a count of WIDE
 * CHARACTERS - {@code swprintf} writes at most that many elements of the
 * destination, and its destination is a {@code wchar_t} array.</p>
 *
 * <p>So the capacity of the destination has to be read in the unit of the
 * size: a narrow printf is measured against the destination's BYTE
 * capacity, a wide one against its ELEMENT count.  Comparing a wide size
 * (characters) with a byte capacity - or a byte size with an element count
 * - reports a program that fits, and the two families of the same shape
 * then disagree about the same program.</p>
 *
 * <p>This reader is a reader of the PROGRAM, not of a rule, so it lives in
 * the analysis layer: the framework must not depend on the rules, and the
 * rule that judges a buffer's capacity is a reader of the program.</p>
 */
public final class SizeArguments {

    /** The families of writes the engine knows. */
    public enum Family {
        /** A copy of bytes: {@code memcpy} / {@code memmove} / {@code wmemcpy}
         *  / {@code wmemmove}. The size is the third argument, in BYTES. */
        MEMCPY,
        /** A copy of a bounded NARROW string: {@code strncpy} /
         *  {@code strncat}. The size is the third argument, in BYTES -
         *  a narrow character is one byte. */
        STRNCPY,
        /** A copy of a bounded WIDE string: {@code wcsncpy} /
         *  {@code wcsncat}. The size is the third argument, in ELEMENTS
         *  - WIDE CHARACTERS, not bytes.  R435: the family used to be
         *  one family with the narrow one, and a reader that forgets
         *  the difference counts wide characters as bytes. */
        WSTRNCPY,
        /** A copy of a WHOLE string: {@code strcpy} / {@code strcat} /
         *  {@code wcscpy} / {@code wcscat}. There is NO size argument -
         *  the write is as long as the source. */
        STRCPY,
        /** A narrow formatted write: {@code snprintf} and friends. The size
         *  is the second argument, in BYTES. */
        NARROW_PRINTF,
        /** A wide formatted write: {@code swprintf} and friends. The size is
         *  the second argument, in ELEMENTS (wide characters). */
        WIDE_PRINTF,
        /** Not a write the engine bounds. */
        NONE
    }

    /** The unit a size is counted in. */
    public enum Unit {
        /** The size counts bytes. */
        BYTES,
        /** The size counts elements of the destination. */
        ELEMENTS
    }

    private SizeArguments() { }

    /**
     * The family of a call, read off its callee's name.
     *
     * @param calleeName the callee's name, as the IR spells it
     * @return the family, or {@link Family#NONE}
     */
    public static Family familyOf(String calleeName) {
        if (calleeName == null) return Family.NONE;
        String low = calleeName.toLowerCase(Locale.ROOT);
        if (low.startsWith("memcpy") || low.startsWith("memmove")
                || low.startsWith("wmemcpy") || low.startsWith("wmemmove")) {
            return Family.MEMCPY;
        }
        if (low.startsWith("wcsncpy") || low.startsWith("wcsncat")) {
            return Family.WSTRNCPY;
        }
        if (low.startsWith("strncpy") || low.startsWith("strncat")) {
            return Family.STRNCPY;
        }
        if (low.startsWith("strcpy") || low.startsWith("strcat")
                || low.startsWith("wcscpy") || low.startsWith("wcscat")) {
            return Family.STRCPY;
        }
        // The wide printf names are read first: a reader that forgets the
        // difference counts wide characters as bytes, and the two families
        // of the same shape then disagree about the same program.
        if (isWidePrintf(low)) return Family.WIDE_PRINTF;
        if (isNarrowPrintf(low)) return Family.NARROW_PRINTF;
        return Family.NONE;
    }

    /**
     * The argument that carries the size of the write, or -1 when the
     * call has none.
     *
     * @param family the family of the call
     * @return the index of the size argument, or -1
     */
    public static int sizeIndex(Family family) {
        if (family == null) return -1;
        return switch (family) {
            case MEMCPY, STRNCPY, WSTRNCPY -> 2;
            case NARROW_PRINTF, WIDE_PRINTF -> 1;
            case STRCPY, NONE -> -1;
        };
    }

    /**
     * The unit the size of this family is counted in.
     *
     * @param family the family of the call
     * @return the unit of the size
     */
    public static Unit sizeUnit(Family family) {
        if (family == null) return Unit.BYTES;
        return switch (family) {
            case WIDE_PRINTF, WSTRNCPY -> Unit.ELEMENTS;
            default -> Unit.BYTES;
        };
    }

    /**
     * The NARROW printf family: {@code snprintf} and friends.
     *
     * <p>The size is a count of BYTES - the same unit as a copy's.</p>
     */
    private static boolean isNarrowPrintf(String low) {
        return low.startsWith("snprintf") || low.startsWith("vsnprintf")
                || low.startsWith("_snprintf") || low.startsWith("_vsnprintf");
    }

    /**
     * The WIDE printf family: {@code swprintf} and friends.
     *
     * <p>The size is a count of WIDE CHARACTERS - the elements of the
     * destination - and not a count of bytes.</p>
     */
    private static boolean isWidePrintf(String low) {
        return low.startsWith("swprintf") || low.startsWith("vswprintf")
                || low.startsWith("snwprintf") || low.startsWith("vsnwprintf")
                || low.startsWith("wvsnprintf")
                || low.startsWith("_snwprintf") || low.startsWith("_vswprintf");
    }
}
