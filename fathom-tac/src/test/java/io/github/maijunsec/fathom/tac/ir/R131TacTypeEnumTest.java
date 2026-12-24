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
package io.github.maijunsec.fathom.tac.ir;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * R131: tests for the new {@link TacType.Enum} first-class
 * enum type. Pre-R131, every enum declaration was demoted to
 * {@link TacType#UNKNOWN} (a {@link TacType.Primitive}
 * placeholder) and the value range was lost on the floor. R131
 * adds a record that carries the enum name + the [minValue,
 * maxValue] range inferred from the enumerator list, so a
 * downstream analysis (IntegerOverflowChecker, BAD_EQ, etc.)
 * can use the bounded range as the operand's value-range
 * constraint instead of the unbounded int range.
 *
 * <p>Companion to {@link R172aTypeCycleTest} (which covers
 * cycle-safe equals on the recursive types); R131 covers the
 * non-recursive but value-bearing {@link TacType.Enum}.
 */
public class R131TacTypeEnumTest {

    @Test
    void enumCarriesNameAndRange() {
        TacType.Enum e = new TacType.Enum("Color", 0L, 6L);
        assertEquals("Color", e.name());
        assertEquals(0L, e.minValue());
        assertEquals(6L, e.maxValue());
        // C standard "enum is int" rule.
        assertEquals(4, e.sizeBytes());
    }

    @Test
    void enumExplicitSizeBytes() {
        // C++11 `enum X : uint16_t {...};` style — out of v1
        // modelling scope but the record supports it.
        TacType.Enum e = new TacType.Enum("Flags", 0L, 65535L, 2);
        assertEquals(2, e.sizeBytes());
    }

    @Test
    void enumToStringIncludesRange() {
        TacType.Enum e = new TacType.Enum("Color", 0L, 6L);
        String s = e.toString();
        assertTrue(s.contains("Color"),
                "toString should carry the name. Got: " + s);
        assertTrue(s.contains("0") && s.contains("6"),
                "toString should carry the [min, max]. Got: " + s);
    }

    @Test
    void enumEqualsAndHashCode() {
        TacType.Enum a = new TacType.Enum("Color", 0L, 6L);
        TacType.Enum b = new TacType.Enum("Color", 0L, 6L);
        TacType.Enum c = new TacType.Enum("Color", 0L, 5L);
        TacType.Enum d = new TacType.Enum("Size",  0L, 6L);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, c, "different maxValue");
        assertNotEquals(a, d, "different name");
    }

    @Test
    void enumRejectsEmptyName() {
        assertThrows(IllegalArgumentException.class,
                () -> new TacType.Enum("", 0L, 1L));
        assertThrows(IllegalArgumentException.class,
                () -> new TacType.Enum(null, 0L, 1L));
    }

    @Test
    void enumRejectsNegativeSizeBytes() {
        assertThrows(IllegalArgumentException.class,
                () -> new TacType.Enum("Color", 0L, 1L, -1));
    }

    @Test
    void enumRejectsInvertedRange() {
        // minValue > maxValue is logically impossible and
        // would let a downstream analysis underflow when
        // computing the value range. Reject at construction
        // time so the IR stays consistent.
        assertThrows(IllegalArgumentException.class,
                () -> new TacType.Enum("Color", 6L, 0L));
    }

    @Test
    void enumAllowsSingleValueRange() {
        // A degenerate enum (e.g. `enum { ONLY = 5 };` or a
        // C++ scoped enum with a single value) is valid.
        TacType.Enum e = new TacType.Enum("Solo", 5L, 5L);
        assertEquals(5L, e.minValue());
        assertEquals(5L, e.maxValue());
    }

    @Test
    void enumAllowsNegativeRange() {
        // Real C enums can hold negative values (e.g.
        // `enum { ERR = -1, OK = 0 };`).
        TacType.Enum e = new TacType.Enum("Status", -1L, 100L);
        assertEquals(-1L, e.minValue());
        assertEquals(100L, e.maxValue());
    }

    @Test
    void enumIsATacType() {
        // The new record must be a valid TacType (R131 expands
        // the sealed permits list). This is the type-system
        // smoke test.
        TacType t = new TacType.Enum("Color", 0L, 6L);
        assertNotNull(t);
        assertTrue(t instanceof TacType.Enum);
    }
}
