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

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;

/**
 * R460 (2026-08-11): points-to lattice value.
 *
 * <p>Refactors the existing {@code PointsToEngine} into a
 * proper {@link DataFlowLattice}. The lattice element is a
 * set of {@link AbstractLoc}s.</p>
 *
 * <p>Lattice structure (subset lattice, ordered by "more
 * specific = smaller set"):</p>
 * <pre>
 *   UNKNOWN  (top, ∅ effectively, or "any location")
 *      │
 *      ▼
 *   { loc_a, loc_b, ... }   (specific set of locations)
 *      │
 *      ▼
 *   BOTTOM  (unreachable, "two paths give different
 *            singleton sets and we can't pick one")
 * </pre>
 *
 * <p>For points-to, the natural meet is "intersection"
 * (a var must point to a location reachable on both paths).
 * The natural join is "union" (a var might point to any
 * location reachable on either path). Both are bounded by
 * the abstract-location universe, so the lattice has finite
 * height and fixpoint iteration terminates.</p>
 */
public final class PointsToSet implements DataFlowLattice<PointsToSet> {

    /** Top: "no information, may point anywhere". */
    public static final PointsToSet UNKNOWN = new PointsToSet(Collections.emptySet(), true);
    /** Bottom: "unreachable, two paths disagree on a singleton". */
    public static final PointsToSet BOTTOM = new PointsToSet(Collections.emptySet(), false);

    public final Set<AbstractLoc> locs;
    /** When {@code true}, the locs set is the universe
     *  (i.e. "any location"); the empty {@code locs} set
     *  is overloaded to mean UNKNOWN for convenience. */
    public final boolean isUniverse;

    private PointsToSet(Set<AbstractLoc> locs, boolean isUniverse) {
        this.locs = Collections.unmodifiableSet(locs);
        this.isUniverse = isUniverse;
    }

    public static PointsToSet of(Set<AbstractLoc> locs) {
        if (locs == null || locs.isEmpty()) return UNKNOWN;
        return new PointsToSet(new LinkedHashSet<>(locs), false);
    }

    public static PointsToSet singleton(AbstractLoc loc) {
        return new PointsToSet(Set.of(loc), false);
    }

    public boolean mayAlias(PointsToSet other) {
        if (this.isUniverse || other.isUniverse) return true;
        if (this.locs.isEmpty() || other.locs.isEmpty()) return true;
        for (AbstractLoc a : this.locs) {
            for (AbstractLoc b : other.locs) {
                if (a.equals(b)) return true;
            }
        }
        return false;
    }

    // ────────── Lattice interface ──────────

    @Override
    public PointsToSet top()    { return UNKNOWN; }
    @Override
    public PointsToSet bottom() { return BOTTOM; }

    /** Meet: intersection. "Var points to a location
     *  reachable on both paths". */
    @Override
    public PointsToSet meet(PointsToSet a, PointsToSet b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a.isUniverse) return b;
        if (b.isUniverse) return a;
        Set<AbstractLoc> intersection = new LinkedHashSet<>(a.locs);
        intersection.retainAll(b.locs);
        if (intersection.isEmpty()) return BOTTOM;
        return new PointsToSet(intersection, false);
    }

    /** Join: union. "Var points to a location reachable
     *  on at least one path". */
    @Override
    public PointsToSet join(PointsToSet a, PointsToSet b) {
        if (a == null) return b;
        if (b == null) return a;
        if (a.isUniverse || b.isUniverse) return UNKNOWN;
        Set<AbstractLoc> union = new LinkedHashSet<>(a.locs);
        union.addAll(b.locs);
        return new PointsToSet(union, false);
    }

    @Override
    public boolean isBottom(PointsToSet v) { return v != null && !v.isUniverse && v.locs.isEmpty(); }

    @Override
    public String toString() {
        if (isUniverse) return "PTS(UNKNOWN)";
        if (locs.isEmpty()) return "PTS(BOTTOM)";
        return "PTS{" + locs + "}";
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof PointsToSet p)) return false;
        return isUniverse == p.isUniverse && Objects.equals(locs, p.locs);
    }

    @Override
    public int hashCode() {
        return Objects.hash(isUniverse, locs);
    }
}
