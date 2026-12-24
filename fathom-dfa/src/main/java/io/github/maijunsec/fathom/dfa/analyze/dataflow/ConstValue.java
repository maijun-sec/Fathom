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

/**
 * R460 (2026-08-11): constant-propagation lattice value.
 *
 * <p>Refactors the existing
 * {@code io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation.ConstantValue}
 * into a proper {@link DataFlowLattice}. The old
 * implementation is preserved (used by R33 / R91-1) for
 * backward compatibility; new code should use this one.</p>
 *
 * <p>Lattice structure (subset lattice, ordered by
 * "more specific"):</p>
 * <pre>
 *   UNKNOWN  (top, "no info")
 *      │
 *      ▼
 *   INT(n)  /  LONG(n)  /  FLOAT(f)  /  DOUBLE(d)  /  STRING(s)  /  ...
 *      │
 *      ▼
 *   CONFLICT (bottom, "two different values assigned")
 * </pre>
 *
 * <p>The R33 const-fold uses {@code meet}: two different
 * integer values assigned to the same var in different
 * blocks meet to UNKNOWN. R91-2 cross-fn uses {@code join}:
 * a param receiving two different values at different call
 * sites joins to UNKNOWN. Same semantics; the new lattice
 * is just typed.</p>
 */
public final class ConstValue implements DataFlowLattice<ConstValue> {

    public enum Kind {
        /** No information (top). */
        UNKNOWN,
        /** Specific value (the kind-specific field). */
        INT, LONG, FLOAT, DOUBLE, BOOLEAN, STRING, CHARACTER,
        /** Two different values assigned (bottom). */
        CONFLICT
    }

    public final Kind kind;
    public final long longVal;   // INT, LONG, BOOLEAN, CHARACTER
    public final double doubleVal; // FLOAT, DOUBLE
    public final String stringVal; // STRING

    private ConstValue(Kind kind, long longVal, double doubleVal, String stringVal) {
        this.kind = kind;
        this.longVal = longVal;
        this.doubleVal = doubleVal;
        this.stringVal = stringVal;
    }

    public static final ConstValue UNKNOWN = new ConstValue(Kind.UNKNOWN, 0, 0.0, null);
    public static final ConstValue CONFLICT = new ConstValue(Kind.CONFLICT, 0, 0.0, null);

    public static ConstValue ofInt(long n)  { return new ConstValue(Kind.INT, n, 0.0, null); }
    public static ConstValue ofLong(long n) { return new ConstValue(Kind.LONG, n, 0.0, null); }
    public static ConstValue ofFloat(double f) { return new ConstValue(Kind.FLOAT, 0, f, null); }
    public static ConstValue ofDouble(double d) { return new ConstValue(Kind.DOUBLE, 0, d, null); }
    public static ConstValue ofBoolean(boolean b) { return new ConstValue(Kind.BOOLEAN, b ? 1 : 0, 0.0, null); }
    public static ConstValue ofString(String s) { return new ConstValue(Kind.STRING, 0, 0.0, Objects.requireNonNull(s)); }
    public static ConstValue ofChar(char c) { return new ConstValue(Kind.CHARACTER, c, 0.0, null); }

    public boolean isUnknown()  { return kind == Kind.UNKNOWN; }
    public boolean isConflict() { return kind == Kind.CONFLICT; }

    // ────────── Lattice interface ──────────

    @Override
    public ConstValue top()    { return UNKNOWN; }
    @Override
    public ConstValue bottom() { return CONFLICT; }

    @Override
    public ConstValue meet(ConstValue a, ConstValue b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a.kind == Kind.UNKNOWN) return b;
        if (b.kind == Kind.UNKNOWN) return a;
        if (a.kind == Kind.CONFLICT) return a;
        if (b.kind == Kind.CONFLICT) return b;
        // both specific: same kind + same value → keep; else CONFLICT
        if (a.kind != b.kind) return CONFLICT;
        return switch (a.kind) {
            case INT, LONG, BOOLEAN, CHARACTER -> a.longVal == b.longVal ? a : CONFLICT;
            case FLOAT, DOUBLE -> a.doubleVal == b.doubleVal ? a : CONFLICT;
            case STRING -> Objects.equals(a.stringVal, b.stringVal) ? a : CONFLICT;
            default -> CONFLICT;
        };
    }

    @Override
    public ConstValue join(ConstValue a, ConstValue b) {
        // For const prop, join == meet: at a join point, two
        // different specific values = UNKNOWN (the "this
        // depends on the path" case).
        if (a == null) return b;
        if (b == null) return a;
        if (a.kind == Kind.UNKNOWN) return a;
        if (b.kind == Kind.UNKNOWN) return b;
        if (a.kind == Kind.CONFLICT) return b;
        if (b.kind == Kind.CONFLICT) return a;
        if (a.kind != b.kind) return UNKNOWN;
        return switch (a.kind) {
            case INT, LONG, BOOLEAN, CHARACTER -> a.longVal == b.longVal ? a : UNKNOWN;
            case FLOAT, DOUBLE -> a.doubleVal == b.doubleVal ? a : UNKNOWN;
            case STRING -> Objects.equals(a.stringVal, b.stringVal) ? a : UNKNOWN;
            default -> UNKNOWN;
        };
    }

    @Override
    public boolean isBottom(ConstValue v) { return v != null && v.kind == Kind.CONFLICT; }

    @Override
    public String toString() {
        return switch (kind) {
            case UNKNOWN -> "UNKNOWN";
            case CONFLICT -> "CONFLICT";
            case INT -> "INT(" + longVal + ")";
            case LONG -> "LONG(" + longVal + ")";
            case BOOLEAN -> "BOOL(" + (longVal != 0) + ")";
            case CHARACTER -> "CHAR(" + (char) longVal + ")";
            case FLOAT -> "FLOAT(" + doubleVal + ")";
            case DOUBLE -> "DOUBLE(" + doubleVal + ")";
            case STRING -> "STR(\"" + stringVal + "\")";
        };
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof ConstValue c)) return false;
        if (kind != c.kind) return false;
        return switch (kind) {
            case INT, LONG, BOOLEAN, CHARACTER -> longVal == c.longVal;
            case FLOAT, DOUBLE -> doubleVal == c.doubleVal;
            case STRING -> Objects.equals(stringVal, c.stringVal);
            default -> true;
        };
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, longVal, doubleVal, stringVal);
    }
}
