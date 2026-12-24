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
 * R460-19 (2026-08-12): unit tests for
 * {@link BufferSizeSummary}.
 *
 * <p>Verifies the basic API: record, lookup,
 * unknown-by-default, immutability of the
 * read-only view.</p>
 */
public class R46019BufferSizeSummaryTest {

    @Test
    void unknownByDefault() {
        BufferSizeSummary s = new BufferSizeSummary();
        assertFalse(s.sizeOf("buf").known,
                "unknown by default");
        assertTrue(s.getSizes().isEmpty(),
                "empty map by default");
    }

    @Test
    void recordKnownSize() {
        BufferSizeSummary s = new BufferSizeSummary();
        s.record("buf", BufferSizeSummary.Size.known(100));
        assertTrue(s.sizeOf("buf").known);
        assertEquals(100L, s.sizeOf("buf").bytes);
    }

    @Test
    void recordUnknownSize() {
        BufferSizeSummary s = new BufferSizeSummary();
        s.record("buf", BufferSizeSummary.Size.unknown());
        assertFalse(s.sizeOf("buf").known);
    }

    @Test
    void recordOverwrites() {
        BufferSizeSummary s = new BufferSizeSummary();
        s.record("buf", BufferSizeSummary.Size.known(50));
        s.record("buf", BufferSizeSummary.Size.known(200));
        assertEquals(200L, s.sizeOf("buf").bytes,
                "second record overwrites first");
    }

    @Test
    void getSizesIsUnmodifiable() {
        BufferSizeSummary s = new BufferSizeSummary();
        s.record("buf", BufferSizeSummary.Size.known(100));
        boolean threw = false;
        try {
            s.getSizes().put("xxx", BufferSizeSummary.Size.known(1));
        } catch (UnsupportedOperationException e) {
            threw = true;
        }
        assertTrue(threw, "getSizes() should be unmodifiable");
    }

    @Test
    void sizeEquality() {
        assertEquals(BufferSizeSummary.Size.known(100),
                BufferSizeSummary.Size.known(100));
        assertEquals(BufferSizeSummary.Size.unknown(),
                BufferSizeSummary.Size.unknown());
    }
}
