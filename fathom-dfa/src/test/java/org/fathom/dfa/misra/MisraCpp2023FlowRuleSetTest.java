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
package org.fathom.dfa.misra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import org.fathom.dfa.analyze.Checker;

/**
 * End-to-end tests for the MISRA C++:2023 <b>flow</b> rule
 * set living in {@code fathom-dfa}.
 *
 * <p>This set contains only the 4 rules that genuinely
 * require the data-flow / taint engine. The other 7 rules
 * (0.1.1, 4.6.1, 8.2.10, 9.6.5, 25.5.3, 28.6.3, 30.0.2)
 * are pure AST checks and live in
 * {@code MisraCpp2023StyleRuleSet} in the
 * {@code fathom-style} module.</p>
 */
class MisraCpp2023FlowRuleSetTest {

    private static MisraCpp2023FlowRuleSet ruleSet;

    @BeforeAll
    static void load() {
        ruleSet = new MisraCpp2023FlowRuleSet();
    }

    @Test
    void all4FlowRulesLoad() {
        assertNotNull(ruleSet);
        assertEquals(4, ruleSet.size(),
                "expected 4 data-flow rules, got " + ruleSet.size());
        assertEquals(4, ruleSet.checkers().size(),
                "checkers should match rule count");
    }

    @Test
    void allRuleIdsAreUnique() {
        Set<String> seen = new HashSet<>();
        for (String id : ruleSet.ruleIds()) {
            assertTrue(id.startsWith("MisraCpp_"),
                    "id not prefixed: " + id);
            assertTrue(seen.add(id), "duplicate id: " + id);
        }
    }

    @Test
    void everyCheckerHasDescription() {
        for (Checker c : ruleSet.checkers()) {
            assertNotNull(c.id(), "no id");
            assertNotNull(c.description(),
                    "no description: " + c.id());
            assertTrue(c.description().contains("MISRA"),
                    "description missing 'MISRA' prefix: "
                            + c.description());
            assertNotNull(c.defaultSeverity(),
                    "no severity: " + c.id());
        }
    }

    @Test
    void expectedRuleIdsPresent() {
        // The 4 DFA-only rules. Stable identifiers —
        // changing them is a breaking change for downstream
        // consumers.
        Set<String> expected = Set.of(
                "MisraCpp_0_3_2",
                "MisraCpp_4_1_3",
                "MisraCpp_6_8_1",
                "MisraCpp_11_6_2");
        assertEquals(expected, new HashSet<>(ruleSet.ruleIds()),
                "the set of flow-rule ids changed");
    }

    @Test
    void checkersHaveMatchingRuleIds() {
        Set<String> checkerIds = new HashSet<>();
        for (Checker c : ruleSet.checkers()) checkerIds.add(c.id());
        for (String rid : ruleSet.ruleIds()) {
            assertTrue(checkerIds.contains(rid),
                    "no checker for rule " + rid);
        }
    }

    @Test
    void defaultRegistryReturnsEngine() {
        // The default registry should at least be non-null
        // and contain the canonical CWE checkers.
        var registry = MisraCpp2023FlowRuleSet.defaultRegistry();
        assertNotNull(registry);
        assertTrue(registry.size() >= 10,
                "default registry should have many checkers, got "
                        + registry.size());
    }

    @Test
    void astOnlyRulesAreNotInFlowSet() {
        // The 7 AST-only "flow" rules are now in
        // MisraCpp2023StyleRuleSet, not here.
        Set<String> styleNow = Set.of(
                "MisraCpp_0_1_1",
                "MisraCpp_4_6_1",
                "MisraCpp_8_2_10",
                "MisraCpp_9_6_5",
                "MisraCpp_25_5_3",
                "MisraCpp_28_6_3",
                "MisraCpp_30_0_2");
        Set<String> flowIds = new HashSet<>(ruleSet.ruleIds());
        for (String id : styleNow) {
            assertTrue(!flowIds.contains(id),
                    "AST-only rule " + id
                            + " should not appear in the flow set");
        }
    }
}
