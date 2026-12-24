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

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460-9 (2026-08-12): path condition tracking for
 * the R460 framework.
 *
 * <p>A path condition is a constraint on a var's
 * value at a given program point. The classic
 * example: after {@code if (x < MAX) { ... }},
 * inside the then-branch, x is known to be
 * {@code x < MAX}. R460-9 uses path conditions to
 * suppress false-positive overflow reports in
 * shadow mode (e.g. {@code if (data < CHAR_MAX)
 * data + 1; } — the +1 is safe due to the guard).</p>
 *
 * <h3>Path-condition representation</h3>
 *
 * <p>A path condition is a map from a var name to
 * a {@link Range} (lower, upper, both inclusive).
 * The path condition is AND'd into the existing
 * fact map when a guard branch is taken. For
 * example, after {@code if (x < 100)} the
 * path condition is {@code Range(x, MIN, 99)}.</p>
 *
 * <h3>Minimal scope</h3>
 *
 * <p>This is a small piece of the larger L3
 * path-sensitive engine. Full path sensitivity
 * (with Z3-based feasibility) is a 2-3 day
 * engineering effort. R460-9 covers the simple
 * case of "if (var < const)" or "if (var > const)"
 * guards — the most common pattern in Juliet
 * goodB2G variants.</p>
 */
public class PathCondition {

    /** A closed range [min, max]. Used to track
     *  the value range a var is known to be in
     *  at a given program point. */
    public static class Range {
        public final long min;
        public final long max;
        public Range(long min, long max) {
            this.min = min;
            this.max = max;
        }
        public static Range unbounded() {
            return new Range(Long.MIN_VALUE, Long.MAX_VALUE);
        }
        public boolean contains(long value) {
            return value >= min && value <= max;
        }
        public Range intersect(Range other) {
            return new Range(
                    Math.max(this.min, other.min),
                    Math.min(this.max, other.max));
        }
        @Override
        public String toString() {
            return "[" + min + ", " + max + "]";
        }
        @Override
        public boolean equals(Object o) {
            if (!(o instanceof Range r)) return false;
            return min == r.min && max == r.max;
        }
        @Override
        public int hashCode() { return Objects.hash(min, max); }
    }

    /** Per-var name, the value range the var is
     *  known to be in. */
    private final Map<String, Range> ranges = new LinkedHashMap<>();

    public PathCondition() {
    }

    public Range rangeOf(String varName) {
        return ranges.getOrDefault(varName, Range.unbounded());
    }

    /** Update the range for a var, intersecting
     *  with the existing range (AND-join). */
    public void update(String varName, Range newRange) {
        Range existing = ranges.getOrDefault(varName,
                Range.unbounded());
        ranges.put(varName, existing.intersect(newRange));
    }

    /** Read-only view of the range map. */
    public Map<String, Range> getRanges() {
        return java.util.Collections.unmodifiableMap(ranges);
    }

    @Override
    public String toString() {
        return "PathCondition" + ranges;
    }
}
