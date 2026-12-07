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
package org.fathom.dfa.analyze;

import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

/**
 * R6.M2: Abstract memory location used by {@link PointsToEngine}.
 *
 * <p>A Steinsgaard-style points-to analysis represents every memory location as
 * a node in a union-find structure. Locations are categorized by their origin:</p>
 *
 * <ul>
 *   <li>{@link Kind#ALLOC} — an abstract heap object created at some
 *       {@link TacInstruction} allocation site ({@code malloc} / {@code new}, etc.).
 *       The instruction reference is kept so that {@link Object#equals} /
 *       {@link Object#hashCode} remain stable across passes.</li>
 *   <li>{@link Kind#VAR} — the address of a named variable
 *       ({@link TacOperand.TacVar}). Used for {@code p = &x} as well as
 *       stack / global addresses.</li>
 *   <li>{@link Kind#FIELD} — a field offset on top of some abstract location
 *       (reserved for the R6.M3 heap model).</li>
 *   <li>{@link Kind#UNKNOWN} — fallback when no origin is available.</li>
 * </ul>
 *
 * <p>Two {@code AbstractLoc}s are equal if and only if their {@link #kind()} and
 * {@link #origin()} are equal. {@link PointsToEngine} may merge them through its
 * {@code UnionFind}, but identity is anchored to the origin, not the merge set.</p>
 */
public final class AbstractLoc {

    public enum Kind { ALLOC, VAR, FIELD, UNKNOWN }

    private final Kind kind;
    private final Object origin;

    private AbstractLoc(Kind kind, Object origin) {
        this.kind = kind;
        this.origin = origin;
    }

    public static AbstractLoc alloc(TacInstruction site) {
        return new AbstractLoc(Kind.ALLOC, site);
    }

    public static AbstractLoc var(TacOperand.TacVar v) {
        return new AbstractLoc(Kind.VAR, v);
    }

    public static AbstractLoc field(AbstractLoc base, String fieldName) {
        return new AbstractLoc(Kind.FIELD,
                new Object[]{base, fieldName});
    }

    public static AbstractLoc unknown() {
        return new AbstractLoc(Kind.UNKNOWN, new Object());
    }

    public Kind kind() { return kind; }
    public Object origin() { return origin; }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof AbstractLoc other)) return false;
        if (this.kind != other.kind) return false;
        if (this.origin == null) return other.origin == null;
        if (this.origin instanceof Object[] a
                && other.origin instanceof Object[] b) {
            if (a.length != b.length) return false;
            for (int i = 0; i < a.length; i++) {
                if (a[i] == null ? b[i] != null : !a[i].equals(b[i]))
                    return false;
            }
            return true;
        }
        return this.origin.equals(other.origin);
    }

    @Override
    public int hashCode() {
        int h = kind.hashCode();
        if (origin instanceof Object[] a) {
            for (Object o : a) h = 31 * h + (o == null ? 0 : o.hashCode());
        } else if (origin != null) {
            h = 31 * h + origin.hashCode();
        }
        return h;
    }

    @Override
    public String toString() {
        switch (kind) {
            case ALLOC: return "alloc(" + origin + ")";
            case VAR:   return "var(" + origin + ")";
            case FIELD: return "field(" + origin + ")";
            default:    return "unknown";
        }
    }
}
