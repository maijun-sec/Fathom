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

import java.util.Objects;
import java.util.Optional;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460 (2026-08-11): taint lattice value.
 *
 * <p>Three-element lattice:
 * <pre>
 *   TOP (no info)
 *    │
 *    ▼
 *   CLEAN ──────────────► TAINTED
 *    │                      │
 *    ▼                      ▼
 *   BOTTOM                BOTTOM (with source)
 * </pre>
 *
 * <p>{@code CLEAN} means the value is provably untainted
 * (e.g. a literal, a const-fold result, a parameter whose
 * R91-2 const value is known).</p>
 *
 * <p>{@code TAINTED} means the value comes from an untrusted
 * source (recv, fscanf, getenv, ...). The {@link #source}
 * records the provenance: which function, which var, which
 * source. Checkers can use the source for ranking /
 * path-construction / user-facing reports.</p>
 *
 * <p>{@code BOTTOM} (unreachable) is the "no solution" case;
 *  it means the value is constrained to be both CLEAN and
 *  TAINTED, which is a contradiction. The lattice
 *  {@link #meet} of CLEAN and TAINTED is BOTTOM.</p>
 */
public final class TaintValue implements DataFlowLattice<TaintValue> {

    /** The kind of taint state. */
    public enum Kind {
        /** No information (initial seed). */
        TOP,
        /** Provably not tainted. */
        CLEAN,
        /** Tainted; {@link #source} describes provenance. */
        TAINTED,
        /** Unreachable (CLEAN ∧ TAINTED is a contradiction). */
        BOTTOM
    }

    public final Kind kind;
    /** Provenance: where the taint came from. {@code null}
     *  for non-tainted values. */
    public final TaintSource source;

    private TaintValue(Kind kind, TaintSource source) {
        this.kind = kind;
        this.source = source;
    }

    public static final TaintValue TOP = new TaintValue(Kind.TOP, null);
    public static final TaintValue CLEAN = new TaintValue(Kind.CLEAN, null);
    public static final TaintValue BOTTOM = new TaintValue(Kind.BOTTOM, null);

    public static TaintValue tainted(TaintSource source) {
        return new TaintValue(Kind.TAINTED, source);
    }

    public boolean isTainted() { return kind == Kind.TAINTED; }
    public boolean isClean()  { return kind == Kind.CLEAN; }
    public boolean isTop()    { return kind == Kind.TOP; }
    public boolean isBottom() { return kind == Kind.BOTTOM; }

    public Optional<TaintSource> sourceOpt() {
        return source == null ? Optional.empty() : Optional.of(source);
    }

    // ────────── Lattice interface ──────────

    @Override
    public TaintValue top() { return TOP; }

    @Override
    public TaintValue bottom() { return BOTTOM; }

    /**
     * Meet (greatest lower bound). For forward dataflow,
     * "what's true on both paths":
     * <ul>
     *   <li>TOP ∧ X = X</li>
     *   <li>BOTTOM ∧ X = BOTTOM (unreachable)</li>
     *   <li>CLEAN ∧ CLEAN = CLEAN</li>
     *   <li>TAINTED ∧ TAINTED = TAINTED (same source preferred)</li>
     *   <li>CLEAN ∧ TAINTED = BOTTOM (contradiction)</li>
     * </ul>
     */
    @Override
    public TaintValue meet(TaintValue a, TaintValue b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a.kind == Kind.TOP) return b;
        if (b.kind == Kind.TOP) return a;
        if (a.kind == Kind.BOTTOM || b.kind == Kind.BOTTOM) return BOTTOM;
        if (a.kind == Kind.CLEAN && b.kind == Kind.CLEAN) return CLEAN;
        if (a.kind == Kind.TAINTED && b.kind == Kind.TAINTED) {
            // Same source: keep; different sources: keep the
            // more specific (union) — represented as tainted
            // with the first source as the canonical one.
            // A refinement could merge sources.
            if (Objects.equals(a.source, b.source)) return a;
            return tainted(a.source);  // canonical
        }
        // CLEAN vs TAINTED: contradiction
        return BOTTOM;
    }

    /**
     * Join (least upper bound). For forward dataflow at a
     * join point, "what's true on at least one path":
     * <ul>
     *   <li>TOP ∨ X = TOP</li>
     *   <li>BOTTOM ∨ X = X</li>
     *   <li>CLEAN ∨ CLEAN = CLEAN</li>
     *   <li>TAINTED ∨ TAINTED = TAINTED (any source wins)</li>
     *   <li>CLEAN ∨ TAINTED = TAINTED (one path tainted → all)</li>
     * </ul>
     */
    @Override
    public TaintValue join(TaintValue a, TaintValue b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a.kind == Kind.TOP) return TOP;
        if (b.kind == Kind.TOP) return TOP;
        if (a.kind == Kind.BOTTOM) return b;
        if (b.kind == Kind.BOTTOM) return a;
        if (a.kind == Kind.TAINTED) {
            if (b.kind == Kind.TAINTED) {
                if (Objects.equals(a.source, b.source)) return a;
                return tainted(a.source);
            }
            // a=TAINTED, b=CLEAN → TAINTED
            return a;
        }
        if (b.kind == Kind.TAINTED) return b;
        // both CLEAN
        return CLEAN;
    }

    @Override
    public boolean isBottom(TaintValue v) { return v != null && v.kind == Kind.BOTTOM; }

    @Override
    public String toString() {
        switch (kind) {
            case TOP:     return "TOP";
            case CLEAN:   return "CLEAN";
            case BOTTOM:  return "BOTTOM";
            case TAINTED: return "TAINTED(" + source + ")";
            default:      return "?";
        }
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof TaintValue t)) return false;
        return kind == t.kind && Objects.equals(source, t.source);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, source);
    }
}
