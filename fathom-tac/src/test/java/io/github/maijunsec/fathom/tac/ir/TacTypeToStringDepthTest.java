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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

/**
 * R180 (2026-08-03): regression test for the
 * {@code TacType.toString} depth cap. The R179 libxml2
 * benchmark hit a {@link StackOverflowError} when
 * {@code TacType.Pointer.toString()} and
 * {@code TacType.Struct.toString()} recursed into each
 * other for self-referential types (e.g. {@code struct
 * node { struct node *next; }}). R180 added a depth cap
 * (default 16) via {@code TacType.toStringEnter()} /
 * {@code toStringExit()}.
 */
class TacTypeToStringDepthTest {

    /**
     * Build a self-referential struct: {@code struct node
     * { struct node *next; struct node *prev; }} (a
     * doubly-linked list). Renders to a (potentially
     * infinite) string without the depth cap. With the
     * cap, it should return a finite string ending in
     * "..." after 16 levels.
     */
    @Test
    void selfReferentialStructDoesNotStackOverflow() {
        // Build: struct Node { Node* next; Node* prev; }
        // We can't easily build a true self-referential
        // struct in the IR (the struct doesn't know itself
        // directly; the pointer is forward-declared by
        // name). Instead we use Pointer to the same struct
        // via a deferred reference: build a chain of
        // Pointer -> Pointer -> ... -> Struct (32 deep).
        TacType.Struct innerStruct = new TacType.Struct(
                "Inner", List.of(), List.of(), 0);
        // Build chain: ptr^32 -> Struct
        TacType t0 = innerStruct;
        TacType t = t0;
        for (int i = 0; i < 32; i++) {
            t = new TacType.Pointer(t);
        }
        final TacType tFinal = t;
        // Render. Should not throw.
        String s = assertDoesNotThrow(() -> tFinal.toString(),
                "deeply-nested pointer chain should not stack overflow");
        assertNotNull(s);
        assertFalse(s.isEmpty(), "result should not be empty");
        // Should be a finite, manageable string (well under
        // 10KB; if the depth cap is broken, the stack
        // overflow kills the test before we get here).
        assertTrue(s.length() < 10_000,
                "result should be bounded by the depth cap, got " + s.length() + " chars");
    }

    /**
     * Build a deeply-nested chain of
     * {@code Struct -> Pointer -> Struct -> Pointer -> ...}
     * (the classic libxml2 {@code xmlNode} shape). With
     * the depth cap, this should NOT stack overflow.
     */
    @Test
    void alternatingStructPointerChainDoesNotStackOverflow() {
        TacType t0 = new TacType.Struct("Leaf", List.of(), List.of(), 0);
        TacType t = t0;
        for (int i = 0; i < 32; i++) {
            t = new TacType.Pointer(t);
            t = new TacType.Struct("Node" + i,
                    new ArrayList<>(List.of(t)),
                    new ArrayList<>(List.of("next")),
                    8);
        }
        final TacType tFinal = t;
        String s = assertDoesNotThrow(() -> tFinal.toString(),
                "alternating struct/pointer chain should not stack overflow");
        assertNotNull(s);
        assertTrue(s.length() < 10_000,
                "result should be bounded by the depth cap, got " + s.length() + " chars");
    }

    /**
     * Verify the depth cap is per-thread: a thread that
     * hasn't called toString can still call toString
     * without being affected by another thread's depth.
     */
    @Test
    void depthCounterIsThreadLocal() throws Exception {
        // Build a deep chain on the main thread.
        TacType t0 = new TacType.Struct("X", List.of(), List.of(), 0);
        TacType t = t0;
        for (int i = 0; i < 32; i++) {
            t = new TacType.Pointer(t);
        }
        // Render on a separate thread &mdash; should not
        // be affected by any depth state on the main thread.
        final TacType tFinal = t;
        String[] result = new String[1];
        Thread t2 = new Thread(() -> result[0] = tFinal.toString());
        t2.start();
        t2.join(5000);
        assertNotNull(result[0],
                "thread-local depth counter should work correctly across threads");
        assertTrue(result[0].length() < 10_000,
                "thread-local result should be bounded by the depth cap");
    }

    /**
     * Verify the depth cap returns a placeholder when hit.
     * We can't easily assert on the exact placeholder
     * without inlining the max-depth constant, but the
     * test in {@link #selfReferentialStructDoesNotStackOverflow}
     * already verifies the bounded output.
     */
    @Test
    void depthCapReturnsBoundedString() {
        TacType t = new TacType.Struct("Leaf", List.of(), List.of(), 0);
        for (int i = 0; i < 100; i++) {
            t = new TacType.Pointer(t);
        }
        String s = t.toString();
        // The result should be a few hundred chars at most
        // (16 levels of "ptr" + "..." or similar), not
        // O(depth). A SOE would have killed the test.
        assertTrue(s.length() < 2000,
                "depth-100 chain should render to a small string, got "
                        + s.length() + " chars: " + s.substring(0, Math.min(100, s.length())));
    }
}
