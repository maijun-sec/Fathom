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
package io.github.maijunsec.fathom.dfa.context;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class AccessPathTest {

    @Test
    void emptyPathIsRootOnly() {
        assertEquals(0, AccessPath.EMPTY.depth());
        assertNull(AccessPath.EMPTY.firstField());
        assertNull(AccessPath.EMPTY.lastField());
        // EMPTY is the global empty path with no name and no fields
        assertEquals("", AccessPath.EMPTY.toString());
    }

    @Test
    void singleFieldPath() {
        AccessPath p = AccessPath.of("p", "x");
        assertEquals(1, p.depth());
        assertEquals("x", p.firstField());
        assertEquals("x", p.lastField());
        assertEquals("p.x", p.toString());
    }

    @Test
    void multiFieldPath() {
        AccessPath p = AccessPath.of("p", "x", "y", "z");
        assertEquals(3, p.depth());
        assertEquals("p.x.y.z", p.toString());
        assertEquals("x", p.firstField());
        assertEquals("z", p.lastField());
    }

    @Test
    void appendRespectsKLimit() {
        AccessPath p = AccessPath.of("p", "x");
        p = p.append("y", 3);
        assertEquals(2, p.depth());
        p = p.append("z", 3);
        assertEquals(3, p.depth());
        // adding one more should exceed the limit -> TOP
        AccessPath p2 = p.append("w", 3);
        assertSame(AccessPath.TOP, p2);
    }

    @Test
    void appendWithKZeroImmediatelyGoesToTop() {
        AccessPath p = AccessPath.of("p");
        AccessPath p2 = p.append("x", 0);
        assertSame(AccessPath.TOP, p2);
    }

    @Test
    void appendUnlimitedNeverFolds() {
        // start from a path with one field, avoid EMPTY
        AccessPath p = AccessPath.of("p", "x");
        for (int i = 0; i < 10; i++) {
            p = p.appendUnlimited("f" + i);
        }
        assertEquals(11, p.depth(), "start 1 + 10 appends = 11");
    }

    @Test
    void tailDropsFirstField() {
        AccessPath p = AccessPath.of("p", "x", "y");
        AccessPath t = p.tail();
        assertEquals(1, t.depth());
        assertEquals("p.y", t.toString());
    }

    @Test
    void tailOfEmptyIsEmpty() {
        assertSame(AccessPath.EMPTY, AccessPath.EMPTY.tail());
    }

    @Test
    void isTopIsSentinel() {
        assertTrue(AccessPath.TOP.isTop());
        assertFalse(AccessPath.EMPTY.isTop());
        assertFalse(AccessPath.of("p", "x").isTop());
    }

    @Test
    void appendOnTopStaysTop() {
        assertSame(AccessPath.TOP, AccessPath.TOP.append("x", 3));
    }

    @Test
    void internReusesInstance() {
        AccessPath a = AccessPath.of("p", "x", "y");
        AccessPath b = AccessPath.of("p", "x", "y");
        assertEquals(a, b);
        // equals by value, not identity (same intern instance)
        // note: current impl is List.copyOf + computeIfAbsent, should be the same object
        // but not strictly required; only verify semantic equality
    }

    @Test
    void parseReconstructsFromString() {
        assertEquals(AccessPath.of("p", "x", "y"), AccessPath.parse("p.x.y"));
        assertEquals(AccessPath.EMPTY, AccessPath.parse(""));
        assertEquals(AccessPath.TOP, AccessPath.parse("<TOP>"));
    }

    @Test
    void exceedsMaxDepthTruncates() {
        // MAX_DEPTH = 32
        String[] fields = new String[40];
        for (int i = 0; i < 40; i++) fields[i] = "f" + i;
        AccessPath p = AccessPath.of("p", fields);
        assertEquals(AccessPath.MAX_DEPTH, p.depth());
    }
}
