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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * R235: a member keeps its own identity.
 *
 * <p>Two defects are pinned here.  A union did not name its members, so
 * every member of a union resolved to the ordinal {@code 0} and a write
 * through one member looked like a write to all of them.  And a member
 * whose position the layout does not know used to fall back to the
 * ordinal {@code 0} as well, so every unresolved member of an aggregate
 * aliased member 0.</p>
 *
 * <p>R284: the first of the two was the wrong way round for a union.  A
 * write through one member of a union <em>is</em> a write through all of
 * them - the members share one storage slot - so a union's members are
 * all at ordinal {@code 0}.  What R235 got right is kept: a union names
 * its members, so a member it does not have is still {@code -1} and does
 * not silently become member 0.  The second defect stands: an unresolved
 * member of an aggregate still gets an ordinal of its own.</p>
 */
class R235FieldOrdinalsTest {

    @Test
    void aUnionNamesItsMembers() {
        TacType.Union union = new TacType.Union("U",
                List.of(TacType.UNKNOWN, TacType.UNKNOWN),
                List.of("i", "f"), 8);
        // R284: the members of a union share one storage slot.
        assertEquals(0, FieldOrdinals.lookup(union, "i"));
        assertEquals(0, FieldOrdinals.lookup(union, "f"));
        assertEquals(-1, FieldOrdinals.lookup(union, "missing"));
    }

    @Test
    void aUnionWithoutNamesIsStillUsable() {
        TacType.Union union = new TacType.Union("U",
                List.of(TacType.UNKNOWN, TacType.UNKNOWN), 8);
        assertEquals(2, union.alternatives().size());
        assertEquals(2, union.memberNames().size());
        assertEquals(-1, FieldOrdinals.lookup(union, "i"));
    }

    @Test
    void anUnresolvedMemberGetsAnOrdinalOfItsOwn() {
        FieldOrdinals ordinals = new FieldOrdinals();
        TacType aggregate = new TacType.Struct("S", List.of(), List.of(), 0);
        int a = ordinals.resolve(aggregate, "a");
        int b = ordinals.resolve(aggregate, "b");
        assertNotEquals(a, b,
                "two unresolved members of the same aggregate alias each other");
        assertTrue(FieldOrdinals.isSynthetic(a));
        assertTrue(FieldOrdinals.isSynthetic(b));
    }

    @Test
    void anUnresolvedMemberKeepsItsOrdinalAcrossLookups() {
        FieldOrdinals ordinals = new FieldOrdinals();
        TacType aggregate = new TacType.Struct("S", List.of(), List.of(), 0);
        int first = ordinals.resolve(aggregate, "a");
        int again = ordinals.resolve(aggregate, "a");
        assertEquals(first, again,
                "the read and the write of a member disagree about its ordinal");
    }

    @Test
    void twoAggregatesDoNotShareTheirUnresolvedMembers() {
        FieldOrdinals ordinals = new FieldOrdinals();
        TacType s = new TacType.Struct("S", List.of(), List.of(), 0);
        TacType t = new TacType.Struct("T", List.of(), List.of(), 0);
        assertNotEquals(ordinals.resolve(s, "x"), ordinals.resolve(t, "x"),
                "the same member name in two aggregates shares an ordinal");
    }

    @Test
    void aKnownMemberKeepsItsExactPosition() {
        FieldOrdinals ordinals = new FieldOrdinals();
        TacType aggregate = new TacType.Struct("S",
                List.of(TacType.UNKNOWN, TacType.UNKNOWN),
                List.of("a", "b"), 8);
        assertEquals(1, ordinals.resolve(aggregate, "b"));
        assertTrue(!FieldOrdinals.isSynthetic(ordinals.resolve(aggregate, "b")));
    }

    @Test
    void theTypeMapperResolvesAUnionMember() {
        TypeMapper mapper = new TypeMapper();
        TacType union = new TacType.Union("U",
                List.of(TacType.UNKNOWN, TacType.UNKNOWN),
                List.of("i", "f"), 8);
        // R284: the members of a union share one storage slot, so they
        // are all at ordinal 0.
        assertEquals(0, mapper.resolvedFieldOrdinal(union, "f"));
    }
}
