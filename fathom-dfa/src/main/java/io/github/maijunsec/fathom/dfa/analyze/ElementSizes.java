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
package io.github.maijunsec.fathom.dfa.analyze;

import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R426: how many bytes one element of a type occupies - the one reader of
 * that question.
 *
 * <p>An array is counted in elements and a pointer in bytes, so the two
 * have to meet somewhere; this is that place.  The reader used to live with
 * the size tables ({@code BufferSizeResolver}), which sit in the rules
 * layer - but the analysis layer needs it as well: the string-bound
 * tracker has to turn the byte count of an ALLOCATED buffer into an
 * element count, and the analysis layer must not depend on the rules
 * layer.  So the reader moved UP, and the rules layer reads it from
 * here.</p>
 *
 * <p>The answer is never zero: a type the IR does not describe (an
 * opaque {@code void *}, an unknown type) has an element size of one
 * byte, which is the conservative reading - an unknown element size must
 * not make a buffer look bigger than it is.</p>
 */
public final class ElementSizes {

    private ElementSizes() { }

    /**
     * The size of one element of the type, in bytes.
     *
     * <p>A pointer is measured by its pointee - the data behind it is
     * what an array of that pointer holds - and an array by its
     * element.</p>
     *
     * @param t the type
     * @return the size in bytes, at least one
     */
    public static int elementByteSize(TacType t) {
        if (t == null) return 1;
        if (t instanceof TacType.Pointer) {
            TacType.Pointer pt = (TacType.Pointer) t;
            if (pt.pointee() == null) return 1;
            return Math.max(1, pt.pointee().sizeBytes());
        }
        if (t instanceof TacType.Array) {
            TacType.Array arr = (TacType.Array) t;
            if (arr.element() == null) return 1;
            return Math.max(1, arr.element().sizeBytes());
        }
        return 1;
    }
}
