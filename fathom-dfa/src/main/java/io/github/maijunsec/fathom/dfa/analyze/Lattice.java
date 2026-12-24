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

/**
 * Join-semilattice (commutative idempotent monoid) used as the value space
 * in dataflow analysis.
 *
 * <p>A lattice has a top() element (no information), a bottom() element
 * (over-constrained), and a meet(Object, Object) operation that combines
 * two values into their greatest lower bound.</p>
 *
 * @param <V> concrete value type
 */
public interface Lattice<V> {

    /** The most general value: "no information yet". */
    V top();

    /** The most specific value: "no solution". */
    V bottom();

    /** The greatest lower bound of a and b. */
    V meet(V a, V b);

    /** True if v is the bottom element (no-information overload). */
    default boolean isBottom(V v) { return false; }
}
