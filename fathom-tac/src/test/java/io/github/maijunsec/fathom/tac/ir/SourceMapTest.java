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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Tests for {@link SourceLocation} and {@link SourceMap}.
 */
class SourceMapTest {

    // ─────────────────────────────────────── SourceLocation basics ────────

    @Test
    void toStringRendersFileLineCol() {
        // start == end → no range suffix
        SourceLocation loc = new SourceLocation("foo.c", 12, 5, 12, 5, null);
        assertEquals("foo.c:12:5", loc.toString());
    }

    @Test
    void toStringRendersRangeWhenDifferent() {
        SourceLocation loc = new SourceLocation("foo.c", 12, 5, 15, 9, null);
        assertEquals("foo.c:12:5..15:9", loc.toString());
    }

    @Test
    void previewLineTruncatesAndStripsNewlines() {
        SourceLocation loc = new SourceLocation("x.c", 1, 1, 1, 2,
                "  int a = 1;\n    // this is a very long comment that should be truncated after about 80 characters so it fits in a tooltip window  ");
        String preview = loc.previewLine().orElseThrow();
        assertTrue(preview.length() <= 80, "preview should be <= 80 chars");
        assertTrue(!preview.contains("\n"));
    }

    @Test
    void builderProducesValidInstance() {
        SourceLocation loc = new SourceLocation.Builder("foo.c", 10, 1)
                .end(10, 20)
                .sourceText("int x = 0;")
                .build();
        assertEquals("foo.c:10:1..10:20", loc.toString());
    }

    @Test
    void validationRejectsInvertedRange() {
        try {
            new SourceLocation("foo.c", 5, 1, 3, 1, null);
            assertTrue(false, "should have thrown");
        } catch (IllegalArgumentException expected) {
            // ok
        }
    }

    // ─────────────────────────────────────── SourceMap identity ─────────

    @Test
    void twoStructurallyEqualInstructionsAreRecordedSeparately() {
        SourceMap m = new SourceMap();
        TacInstruction a = new TacInstruction.Assign(
                new TacOperand.TacVar("x", 0, TacType.UNKNOWN),
                new TacOperand.TacConst(0, TacType.UNKNOWN));
        TacInstruction b = new TacInstruction.Assign(
                new TacOperand.TacVar("x", 0, TacType.UNKNOWN),
                new TacOperand.TacConst(0, TacType.UNKNOWN));
        assertEquals(a, b, "sanity: two Assigns with the same operands are structurally equal");
        SourceLocation locA = new SourceLocation("foo.c", 1, 1, 1, 2, null);
        SourceLocation locB = new SourceLocation("foo.c", 5, 1, 5, 2, null);
        m.recordInstruction(a, locA);
        m.recordInstruction(b, locB);
        assertEquals(locA, m.instructionLocation(a).orElseThrow());
        assertEquals(locB, m.instructionLocation(b).orElseThrow());
    }

    @Test
    void recordVariableAndFunction() {
        SourceMap m = new SourceMap();
        TacOperand.TacVar v = new TacOperand.TacVar("x", 0, TacType.UNKNOWN);
        SourceLocation loc = new SourceLocation("foo.c", 3, 1, 3, 4, null);
        m.recordVariable(v, loc);
        m.recordFunction("main", loc);
        m.recordGlobal("g", loc);
        assertEquals(loc, m.variableLocation(v).orElseThrow());
        assertEquals(loc, m.functionLocation("main").orElseThrow());
        assertEquals(loc, m.globalLocation("g").orElseThrow());
        assertEquals(3, m.size());
    }

    @Test
    void mergeCombinesMaps() {
        SourceMap a = new SourceMap();
        SourceMap b = new SourceMap();
        TacOperand.TacVar v1 = new TacOperand.TacVar("x", 0, TacType.UNKNOWN);
        TacOperand.TacVar v2 = new TacOperand.TacVar("y", 0, TacType.UNKNOWN);
        a.recordVariable(v1, new SourceLocation("a.c", 1, 1, 1, 2, null));
        b.recordVariable(v2, new SourceLocation("b.c", 2, 1, 2, 2, null));
        SourceMap merged = SourceMap.merged(a, b);
        assertEquals(2, merged.size());
        assertNotNull(merged.variableLocation(v1).orElseThrow());
        assertNotNull(merged.variableLocation(v2).orElseThrow());
    }

    @Test
    void missingInstructionReturnsEmpty() {
        SourceMap m = new SourceMap();
        TacInstruction a = new TacInstruction.Nop();
        assertTrue(m.instructionLocation(a).isEmpty());
    }
}