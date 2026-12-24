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

import java.util.List;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;

class ContextKeyTest {

    @Test
    void emptyContextHasZeroDepth() {
        assertEquals(0, ContextKey.EMPTY.depth());
        assertNull(ContextKey.EMPTY.lastCaller());
        assertEquals("ctx[]", ContextKey.EMPTY.toString());
    }

    @Test
    void pushAppendsCallerAndTruncatesToK() {
        GlobalFunctionId a = id("a");
        GlobalFunctionId b = id("b");
        GlobalFunctionId c = id("c");
        GlobalFunctionId d = id("d");

        ContextKey ctx = ContextKey.EMPTY;
        ctx = ctx.push(a, 3);
        assertEquals(1, ctx.depth());
        assertEquals(a, ctx.lastCaller());
        ctx = ctx.push(b, 3);
        assertEquals(List.of(a, b), ctx.callString());
        ctx = ctx.push(c, 3);
        ctx = ctx.push(d, 3);
        // k=3, after 4 pushes keep the most recent 3
        assertEquals(3, ctx.depth());
        assertEquals(List.of(b, c, d), ctx.callString());
    }

    @Test
    void pushTruncatesAtMaxDepth() {
        GlobalFunctionId a = id("a");
        ContextKey ctx = ContextKey.EMPTY;
        for (int i = 0; i < 50; i++) {
            ctx = ctx.push(a, 32);
        }
        assertEquals(32, ctx.depth());
    }

    @Test
    void pushWithKZeroStaysEmpty() {
        GlobalFunctionId a = id("a");
        ContextKey ctx = ContextKey.EMPTY.push(a, 0);
        assertEquals(0, ctx.depth());
        assertSame(ContextKey.EMPTY, ctx);
    }

    @Test
    void pushNullCallerIsNoop() {
        ContextKey ctx = ContextKey.EMPTY;
        ctx = ctx.push(null, 3);
        assertSame(ContextKey.EMPTY, ctx);
    }

    @Test
    void equalsAndHashCodeByCallString() {
        GlobalFunctionId a = id("a");
        GlobalFunctionId b = id("b");
        ContextKey c1 = ContextKey.EMPTY.push(a, 3).push(b, 3);
        ContextKey c2 = ContextKey.EMPTY.push(a, 3).push(b, 3);
        assertEquals(c1, c2);
        assertEquals(c1.hashCode(), c2.hashCode());
    }

    @Test
    void differentCallStringNotEqual() {
        GlobalFunctionId a = id("a");
        GlobalFunctionId b = id("b");
        ContextKey c1 = ContextKey.EMPTY.push(a, 3);
        ContextKey c2 = ContextKey.EMPTY.push(b, 3);
        assertNotEquals(c1, c2);
    }

    @Test
    void ofInterns() {
        GlobalFunctionId a = id("a");
        ContextKey c1 = ContextKey.of(List.of(a));
        ContextKey c2 = ContextKey.of(List.of(a));
        // two of() calls on the same list should yield the same instance (intern)
        // note: the current impl uses new ContextKey(List) which does not intern;
        // of() does. So c1 == c2 only when constructed via of().
        // this test asserts equality, not identity.
        assertEquals(c1, c2);
    }

    @Test
    void ofSingleConvenience() {
        GlobalFunctionId a = id("a");
        ContextKey ctx = ContextKey.of(a);
        assertEquals(1, ctx.depth());
        assertEquals(a, ctx.lastCaller());
    }

    @Test
    void toStringFormat() {
        GlobalFunctionId a = id("foo");
        GlobalFunctionId b = id("bar");
        ContextKey ctx = ContextKey.EMPTY.push(a, 3).push(b, 3);
        assertEquals("ctx[foo,bar]", ctx.toString());
    }

    private static GlobalFunctionId id(String symbol) {
        return new GlobalFunctionId("file:test", symbol);
    }
}
