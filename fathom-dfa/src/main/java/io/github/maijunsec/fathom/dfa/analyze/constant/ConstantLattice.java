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
package io.github.maijunsec.fathom.dfa.analyze.constant;

import java.util.Optional;
import io.github.maijunsec.fathom.dfa.analyze.Lattice;

/**
 * Lattice for sparse constant propagation on SSA variables.
 *
 * <p>Top (T) = unknown — we have no information yet. Bottom (B) = over-constrained
 * — at least two definitions disagree on the value. Constants are the leaves
 * of the lattice.</p>
 *
 * <p>Meet rules:
 * <ul>
 *   <li>meet(T, x) = x</li>
 *   <li>meet(B, _) = B</li>
 *   <li>meet(c1, c1) = c1</li>
 *   <li>meet(c1, c2) = B if c1 != c2</li>
 * </ul>
 */
public final class ConstantLattice implements Lattice<ConstantLattice.Value> {

    public static final Value TOP    = new Value(Kind.TOP, null);
    public static final Value BOTTOM = new Value(Kind.BOTTOM, null);

    public enum Kind { TOP, BOTTOM, CONST }

    public record Value(Kind kind, Object constant) {
        public Value {
            if (kind == Kind.CONST && constant == null) {
                throw new IllegalArgumentException("CONST must carry a value");
            }
            if (kind != Kind.CONST && constant != null) {
                throw new IllegalArgumentException("only CONST carries a value");
            }
        }
        public static Value ofConst(Object c) { return new Value(Kind.CONST, c); }
        public static Value ofTop()    { return TOP; }
        public static Value ofBottom() { return BOTTOM; }
        public boolean isConst() { return kind == Kind.CONST; }
        public Optional<Object> asConst() {
            return kind == Kind.CONST ? Optional.of(constant) : Optional.empty();
        }
    }

    @Override public Value top()    { return TOP; }
    @Override public Value bottom() { return BOTTOM; }

    @Override
    public Value meet(Value a, Value b) {
        if (a == TOP)    return b;
        if (b == TOP)    return a;
        if (a == BOTTOM || b == BOTTOM) return BOTTOM;
        if (a.constant.equals(b.constant)) return a;
        return BOTTOM;
    }
}
