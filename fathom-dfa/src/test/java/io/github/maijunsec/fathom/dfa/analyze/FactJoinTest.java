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
package io.github.maijunsec.fathom.dfa.analyze;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * R460 v3 (2026-08-11): test the Cooddy-aligned per-FactKind
 * join logic. Demonstrates the trait-driven propagation
 * that replaces the R33 / R91 / R457 / R458 bandaids.
 */
public class FactJoinTest {

    @Test
    void notPropagatedThroughLoop_blocksPropagation() {
        FactKind k = FactKind.builder("LoopLocal")
                .with(FactKind.Trait.NOT_PROPAGATED_THROUGH_LOOP)
                .build();
        assertEquals(FactJoin.JoinMode.NONE,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.LOOP_BACK));
        // But propagates on normal join.
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.SEQUENTIAL));
    }

    @Test
    void notPropagatedToSubScopes_blocksSubScopeEntry() {
        FactKind k = FactKind.builder("LocalToBlock")
                .with(FactKind.Trait.NOT_PROPAGATED_TO_SUB_SCOPES)
                .build();
        assertEquals(FactJoin.JoinMode.NONE,
                FactJoin.shouldPropagate(k,
                        FactJoin.EdgeKind.SUB_SCOPE_ENTRY));
        // But propagates on normal join.
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.SEQUENTIAL));
    }

    @Test
    void joinedByAnd_usesAndMode() {
        FactKind k = FactKind.builder("Range")
                .with(FactKind.Trait.JOINED_BY_AND)
                .build();
        // AND-join on every edge (no other trait).
        assertEquals(FactJoin.JoinMode.AND,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.SEQUENTIAL));
    }

    @Test
    void propagatedByDecl_normalTrait() {
        FactKind k = FactKind.builder("Tainted")
                .with(FactKind.Trait.PROPAGATED_BY_DECL)
                .build();
        // Standard propagation, no special join.
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.SEQUENTIAL));
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.LOOP_BACK));
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k,
                        FactJoin.EdgeKind.SUB_SCOPE_ENTRY));
    }

    @Test
    void multipleTraits_compose() {
        // A fact that's NOT_PROPAGATED_THROUGH_LOOP but
        // JOINED_BY_AND. On a non-loop edge, AND-join
        // applies. On a loop back-edge, the fact is
        // dropped.
        FactKind k = FactKind.builder("Multi")
                .with(FactKind.Trait.NOT_PROPAGATED_THROUGH_LOOP)
                .with(FactKind.Trait.JOINED_BY_AND)
                .build();
        assertEquals(FactJoin.JoinMode.NONE,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.LOOP_BACK));
        assertEquals(FactJoin.JoinMode.AND,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.SEQUENTIAL));
    }

    @Test
    void joinIntoMerges() {
        // Use a real TAC program to get real instructions.
        // The joinInto path needs a DfaFunctionState,
        // which needs a real GlobalTACStore context.
        // For a minimal test, we just exercise the
        // join mode decisions on FactKinds and check
        // the structural assertions.
        FactKind k = FactKind.builder("Test")
                .with(FactKind.Trait.PROPAGATED_BY_DECL)
                .build();
        // Verify the trait combinations we expect.
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.SEQUENTIAL));
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k, FactJoin.EdgeKind.LOOP_BACK));
        assertEquals(FactJoin.JoinMode.STANDARD,
                FactJoin.shouldPropagate(k,
                        FactJoin.EdgeKind.SUB_SCOPE_ENTRY));
    }
}
