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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import io.github.maijunsec.fathom.dfa.analyze.Lattice;

/**
 * R460 (2026-08-11): unified data flow lattice.
 *
 * <p>Extends the existing {@link Lattice} interface with
 * {@code join} (least upper bound, for forward dataflow) and
 * {@code widening} (for narrowing-widening refinement, used
 * by the L3 path-sensitive engine when fixpoint iteration
 * would otherwise diverge).</p>
 *
 * <p>Why a new interface vs. extending the existing
 * {@link Lattice}: the existing one is in the {@code analyze}
 * package and is used by 0 checkers; placing the new one in
 * {@code analyze.dataflow} makes the framework boundary
 * explicit. The old interface remains for backward
 * compatibility.</p>
 *
 * @param <V> concrete value type (e.g. {@code TaintValue},
 *            {@code ConstValue}, {@code PointsToSet})
 */
public interface DataFlowLattice<V> extends Lattice<V> {

    /** Least upper bound. For forward dataflow, "merge two
     *  paths' facts at a join point". For backward dataflow
     *  (kill analysis), use {@code meet} instead. */
    V join(V a, V b);

    /** Widening operator. Used when fixpoint iteration
     *  would otherwise diverge (e.g. infinite ascending
     *  chains in a non-Noetherian lattice). Default: just
     *  return {@code join(a, b)} — the L1/L2 engines
     *  always terminate because they use finite-height
     *  lattices. L3 may need a real widening. */
    default V widening(V a, V b) { return join(a, b); }
}
