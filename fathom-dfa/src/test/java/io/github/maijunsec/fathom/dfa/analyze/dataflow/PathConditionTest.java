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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * R460-9 (2026-08-12): tests for
 * {@link PathCondition}.
 *
 * <p>Verifies the simple range-tracking logic used
 * to suppress false-positive overflow reports in
 * shadow mode. The legacy
 * {@code IntegerOverflowChecker} uses Z3
 * path-feasibility for full path sensitivity; this
 * is a minimal scope covering the most common
 * guard pattern: {@code if (x < MAX)}.</p>
 */
public class PathConditionTest {

    @Test
    void unboundedByDefault() {
        PathCondition pc = new PathCondition();
        assertEquals(PathCondition.Range.unbounded(),
                pc.rangeOf("x"));
    }

    @Test
    void updateSetsRange() {
        PathCondition pc = new PathCondition();
        pc.update("x", new PathCondition.Range(0, 99));
        assertEquals(new PathCondition.Range(0, 99),
                pc.rangeOf("x"));
    }

    @Test
    void updateIntersectsExistingRange() {
        PathCondition pc = new PathCondition();
        pc.update("x", new PathCondition.Range(0, 99));
        // Tighten to [10, 50]
        pc.update("x", new PathCondition.Range(10, 50));
        assertEquals(new PathCondition.Range(10, 50),
                pc.rangeOf("x"),
                "second update should intersect with the first");
    }

    @Test
    void rangeContains() {
        PathCondition.Range r = new PathCondition.Range(0, 99);
        assertTrue(r.contains(50));
        assertTrue(r.contains(0));
        assertTrue(r.contains(99));
        assertFalse(r.contains(-1));
        assertFalse(r.contains(100));
    }

    @Test
    void rangeIntersectTakesTighter() {
        PathCondition.Range r1 = new PathCondition.Range(0, 99);
        PathCondition.Range r2 = new PathCondition.Range(50, 200);
        assertEquals(new PathCondition.Range(50, 99),
                r1.intersect(r2));
    }

    @Test
    void pathConditionPreventsOverflow() {
        // Juliet goodB2G pattern: if (data < CHAR_MAX)
        // data + 1. The path condition says data < 127,
        // so data + 1 < 128, no overflow.
        PathCondition pc = new PathCondition();
        pc.update("data", new PathCondition.Range(
                Byte.MIN_VALUE, Byte.MAX_VALUE - 1));
        // data is in [-128, 126] — adding 1 is safe
        PathCondition.Range dataRange = pc.rangeOf("data");
        // data + 1 is in [-127, 127]
        assertTrue(dataRange.contains(126));
        assertFalse(dataRange.contains(127),
                "data is < 127, so data+1 < 128, no overflow");
    }
}
