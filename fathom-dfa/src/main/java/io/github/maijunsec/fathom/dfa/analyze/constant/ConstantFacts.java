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

import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * Per-function constant-propagation result, with a query API used by checkers.
 *
 * <p>Wraps the result map from {@link SparseConstantPropagation}, exposing:</p>
 * <ul>
 *   <li>{@link #isConst(TacOperand)} — can the operand be proven a compile-time constant?</li>
 *   <li>{@link #asConst(TacOperand)} — return the proven constant value (if any).</li>
 *   <li>{@link #bothConst(TacOperand, TacOperand)} — are both operands proven constant?
 *       Used to suppress arithmetic-overflow findings in
 *       {@code data = 2; result = data + 1;} style Juliet goodG2B patterns.</li>
 * </ul>
 *
 * <p>Planned to live on {@link DfaFunctionState} as a
 * per-function cache so each checker doesn't re-run the analysis. R33.</p>
 */
public final class ConstantFacts {

    private final Map<TacOperand.TacVar, ConstantLattice.Value> facts;

    private ConstantFacts(Map<TacOperand.TacVar, ConstantLattice.Value> facts) {
        this.facts = Map.copyOf(facts);
    }

    /** Run sparse constant propagation on {@code fn} and return the result.
     *  The expensive parts (analyze() + fixed point) run only once per function. */
    public static ConstantFacts of(TacFunction fn) {
        Objects.requireNonNull(fn, "fn");
        return new ConstantFacts(new SparseConstantPropagation(fn).propagate());
    }

    /** Returns true iff {@code op} is provably a known constant. */
    public boolean isConst(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) {
            if (op instanceof TacOperand.TacVar v) {
                ConstantLattice.Value f = facts.get(v);
                return f != null && f.isConst();
            }
            return false;
        }
        Object v = c.value();
        return v instanceof Integer || v instanceof Long
                || v instanceof Short || v instanceof Byte
                || v instanceof Character
                // R36: float / double literals are also tracked
                // as constants (via the transferFromAssign path
                // in SparseConstantPropagation). BinaryOp
                // folding does not yet handle float arithmetic;
                // only the literal-assign path is wired up. This
                // is enough to handle Juliet CWE-369 goodG2B
                // patterns like `data = 2.0F;` followed by
                // `100.0 / data`.
                || v instanceof Float || v instanceof Double;
    }

    /** The constant value of {@code op} (if provable). Returns empty
     *  when the operand is not a known constant. The return value is
     *  a {@link Long} (the widest integer type we track); callers
     *  don't have to switch on boxed primitive type. Float / Double
     *  facts are not in this view — callers that need to handle
     *  them should use {@link #asNumberConst(TacOperand)} instead. */
    public Optional<Long> asConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer i)  return Optional.of(i.longValue());
            if (v instanceof Long l)     return Optional.of(l);
            if (v instanceof Short s)    return Optional.of(s.longValue());
            if (v instanceof Byte b)     return Optional.of(b.longValue());
            if (v instanceof Character ch) return Optional.of((long) ch.charValue());
            return Optional.empty();
        }
        if (op instanceof TacOperand.TacVar v) {
            ConstantLattice.Value f = facts.get(v);
            if (f == null || !f.isConst()) {
                return Optional.empty();
            }
            Object cv = f.constant();
            if (cv instanceof Integer i)  return Optional.of(i.longValue());
            if (cv instanceof Long l)     return Optional.of(l);
            if (cv instanceof Short s)    return Optional.of(s.longValue());
            if (cv instanceof Byte b)     return Optional.of(b.longValue());
            if (cv instanceof Character ch) return Optional.of((long) ch.charValue());
            return Optional.empty();
        }
        return Optional.empty();
    }

    /**
     * R36: the numeric value (Integer / Long / Short / Byte /
     * Character / Float / Double) of {@code op}, if provable. Returns
     * empty when the operand is not a known numeric constant.
     * Checkers that need to handle both integer and float facts
     * use this; for purely integer predicates
     * (e.g. {@link
     * IntegerOverflowChecker#operandsConstAndSafe}),
     * the narrower {@link #asConst} is the right tool, because the
     * existing integer-range semantics don't apply to Float / Double.
     */
    public Optional<Number> asNumberConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer i)  return Optional.of(i.longValue());
            if (v instanceof Long l)     return Optional.of(l);
            if (v instanceof Short s)    return Optional.of(s.longValue());
            if (v instanceof Byte b)     return Optional.of(b.longValue());
            if (v instanceof Character ch) return Optional.of((long) ch.charValue());
            if (v instanceof Float f)    return Optional.of(f);
            if (v instanceof Double d)   return Optional.of(d);
            return Optional.empty();
        }
        if (op instanceof TacOperand.TacVar v) {
            ConstantLattice.Value f = facts.get(v);
            if (f == null || !f.isConst()) {
                return Optional.empty();
            }
            Object cv = f.constant();
            if (cv instanceof Integer i)  return Optional.of(i.longValue());
            if (cv instanceof Long l)     return Optional.of(l);
            if (cv instanceof Short s)    return Optional.of(s.longValue());
            if (cv instanceof Byte b)     return Optional.of(b.longValue());
            if (cv instanceof Character ch) return Optional.of((long) ch.charValue());
            if (cv instanceof Float fl)   return Optional.of(fl);
            if (cv instanceof Double dbl) return Optional.of(dbl);
            return Optional.empty();
        }
        return Optional.empty();
    }

    /** Convenience: true when both operands are provably constant. */
    public boolean bothConst(TacOperand a, TacOperand b) {
        return isConst(a) && isConst(b);
    }

    /** Read-only access to the underlying fact map; mainly for tests and diagnostics. */
    public Map<TacOperand.TacVar, ConstantLattice.Value> facts() {
        return facts;
    }
}
