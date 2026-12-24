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

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460 (2026-08-11): unit tests for the unified data flow
 * lattice primitives. Validates that {@link TaintValue},
 * {@link ConstValue}, {@link PointsToSet} implement
 * proper lattice semantics: meet, join, top, bottom,
 * idempotence, commutativity, associativity.
 */
public class R460LatticeTest {

    // ────────── TaintValue ──────────

    @Test
    void taint_top_meet_x_is_x() {
        assertEquals(TaintValue.CLEAN, TaintValue.TOP.meet(TaintValue.TOP, TaintValue.CLEAN));
        assertEquals(TAINTED_FAKE, TaintValue.TOP.meet(TaintValue.TOP, TAINTED_FAKE));
        assertEquals(TaintValue.BOTTOM, TaintValue.TOP.meet(TaintValue.TOP, TaintValue.BOTTOM));
    }

    @Test
    void taint_clean_meet_tainted_is_bottom() {
        // CLEAN ∧ TAINTED is a contradiction
        assertEquals(TaintValue.BOTTOM, TaintValue.TOP.meet(TaintValue.CLEAN, TAINTED_FAKE));
    }

    @Test
    void taint_join_is_associative() {
        TaintValue a = TaintValue.CLEAN;
        TaintValue b = TAINTED_FAKE;
        TaintValue c = TaintValue.CLEAN;
        // (a ∨ b) ∨ c == a ∨ (b ∨ c)
        TaintValue left = TaintValue.TOP.join(TaintValue.TOP.join(a, b), c);
        TaintValue right = TaintValue.TOP.join(a, TaintValue.TOP.join(b, c));
        assertEquals(left, right);
    }

    @Test
    void taint_meet_is_commutative() {
        assertEquals(
                TaintValue.TOP.meet(TaintValue.CLEAN, TAINTED_FAKE),
                TaintValue.TOP.meet(TAINTED_FAKE, TaintValue.CLEAN));
    }

    // ────────── ConstValue ──────────

    @Test
    void const_int_meet_same_value_keeps() {
        ConstValue a = ConstValue.ofInt(5);
        ConstValue b = ConstValue.ofInt(5);
        assertEquals(a, ConstValue.UNKNOWN.meet(a, b));
    }

    @Test
    void const_int_meet_different_value_is_conflict() {
        ConstValue a = ConstValue.ofInt(5);
        ConstValue b = ConstValue.ofInt(7);
        assertEquals(ConstValue.CONFLICT, ConstValue.UNKNOWN.meet(a, b));
    }

    @Test
    void const_int_join_different_value_is_unknown() {
        ConstValue a = ConstValue.ofInt(5);
        ConstValue b = ConstValue.ofInt(7);
        assertEquals(ConstValue.UNKNOWN, ConstValue.UNKNOWN.join(a, b));
    }

    @Test
    void const_unknown_is_top() {
        assertTrue(ConstValue.UNKNOWN.isUnknown());
        assertFalse(ConstValue.UNKNOWN.isConflict());
    }

    @Test
    void const_conflict_is_bottom() {
        assertTrue(ConstValue.CONFLICT.isConflict());
        assertTrue(ConstValue.UNKNOWN.isBottom(ConstValue.CONFLICT));
    }

    // ────────── PointsToSet ──────────

    @Test
    void pts_meet_intersection() {
        AbstractLoc a = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("a", 0, null));
        AbstractLoc b = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("b", 0, null));
        AbstractLoc c = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("c", 0, null));
        PointsToSet s1 = PointsToSet.of(java.util.Set.of(a, b));
        PointsToSet s2 = PointsToSet.of(java.util.Set.of(b, c));
        PointsToSet meet = PointsToSet.UNKNOWN.meet(s1, s2);
        assertTrue(meet.locs.contains(b));
        assertFalse(meet.locs.contains(a));
        assertFalse(meet.locs.contains(c));
    }

    @Test
    void pts_meet_empty_intersection_is_bottom() {
        AbstractLoc a = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("a", 0, null));
        AbstractLoc b = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("b", 0, null));
        PointsToSet s1 = PointsToSet.of(java.util.Set.of(a));
        PointsToSet s2 = PointsToSet.of(java.util.Set.of(b));
        assertEquals(PointsToSet.BOTTOM, PointsToSet.UNKNOWN.meet(s1, s2));
    }

    @Test
    void pts_join_union() {
        AbstractLoc a = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("a", 0, null));
        AbstractLoc b = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("b", 0, null));
        PointsToSet s1 = PointsToSet.of(java.util.Set.of(a));
        PointsToSet s2 = PointsToSet.of(java.util.Set.of(b));
        PointsToSet joined = PointsToSet.UNKNOWN.join(s1, s2);
        assertEquals(2, joined.locs.size());
    }

    @Test
    void pts_may_alias() {
        AbstractLoc a = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("a", 0, null));
        AbstractLoc b = AbstractLoc.var(new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("b", 0, null));
        PointsToSet s1 = PointsToSet.singleton(a);
        PointsToSet s2 = PointsToSet.singleton(b);
        PointsToSet s3 = PointsToSet.singleton(a);
        assertFalse(s1.mayAlias(s2));
        assertTrue(s1.mayAlias(s3));
    }

    // ────────── Helpers for tests ──────────

    /**
     * Convenience constant for tests: a {@link TaintValue}
     * tainted by a dummy source. Avoids each test having
     * to construct a full {@link TaintSource}.
     */
    private static final TaintValue TAINTED_FAKE = TaintValue.tainted(
            new TaintSource("dummy", "x", 0, "recv", 0));
}
