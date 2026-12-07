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
package org.fathom.style.misra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import org.fathom.style.AliasedStyleChecker;
import org.fathom.style.StyleChecker;

/**
 * Tests for the MISRA C++:2023 <b>style</b> rule set
 * (175 AST-only rules). The rules are loaded as
 * {@link StyleChecker} instances, each wrapped with its
 * MISRA rule id via an {@link AliasedStyleChecker}.
 *
 * <p>Of the 175 rules, 168 are the original AST-only MISRA
 * rules and 7 are the "flow" rules that turned out to be
 * pure AST (0.1.1, 4.6.1, 8.2.10, 9.6.5, 25.5.3, 28.6.3,
 * 30.0.2). The remaining 4 flow-only rules
 * (0.3.2, 4.1.3, 6.8.1, 11.6.2) live in
 * {@code MisraCpp2023FlowRuleSet} in the
 * {@code fathom-dfa} module.</p>
 */
class MisraCpp2023StyleRuleSetTest {

    private static MisraCpp2023StyleRuleSet ruleSet;

    @BeforeAll
    static void load() {
        ruleSet = new MisraCpp2023StyleRuleSet();
    }

    @Test
    void all175StyleRulesLoad() {
        assertNotNull(ruleSet);
        assertEquals(175, ruleSet.size(),
                "expected 175 style rules, got " + ruleSet.size());
        assertEquals(175, ruleSet.checkers().size(),
                "checkers should match rule count");
    }

    @Test
    void allRuleIdsAreUnique() {
        Set<String> seen = new HashSet<>();
        for (String id : ruleSet.ruleIds()) {
            assertTrue(id.startsWith("MisraCpp_"),
                    "id not prefixed with MisraCpp_: " + id);
            assertTrue(seen.add(id), "duplicate id: " + id);
        }
    }

    @Test
    void everyCheckerIsAliased() {
        // Every checker should be wrapped in an
        // AliasedStyleChecker (so its id is the MISRA id,
        // not the semantic id).
        for (StyleChecker c : ruleSet.checkers()) {
            assertTrue(c instanceof AliasedStyleChecker,
                    "expected AliasedStyleChecker, got "
                            + c.getClass().getSimpleName()
                            + " for rule " + c.ruleId());
        }
    }

    @Test
    void everyAliasedCheckerHasMisraName() {
        for (StyleChecker c : ruleSet.checkers()) {
            assertTrue(c.ruleName().contains("MISRA Rule"),
                    "expected MISRA Rule prefix in name: "
                            + c.ruleName());
            assertTrue(c.ruleName().matches(
                            ".*MISRA Rule \\d+\\.\\d+\\.\\d+:.*"),
                    "name should contain 'MISRA Rule X.Y.Z:' prefix: "
                            + c.ruleName());
        }
    }

    @Test
    void everyAliasedCheckerDelegatesToSemanticChecker() {
        for (StyleChecker c : ruleSet.checkers()) {
            AliasedStyleChecker ac = (AliasedStyleChecker) c;
            StyleChecker semantic = ac.delegate();
            assertNotNull(semantic);
            assertTrue(semantic.ruleId().matches("[a-z][a-z0-9-]+"),
                    "semantic id should be kebab-case: "
                            + semantic.ruleId());
            assertNotNull(semantic.ruleName());
        }
    }

    @Test
    void dfaOnlyRulesAreNotInStyleSet() {
        // The 4 rules that genuinely need the DFA engine
        // (taint / lifetime / uninit) live in
        // MisraCpp2023FlowRuleSet, not here.
        Set<String> dfaOnly = Set.of(
                "MisraCpp_0_3_2",
                "MisraCpp_4_1_3",
                "MisraCpp_6_8_1",
                "MisraCpp_11_6_2");
        Set<String> styleIds = new HashSet<>(ruleSet.ruleIds());
        for (String id : dfaOnly) {
            assertTrue(!styleIds.contains(id),
                    "DFA-only rule " + id
                            + " should not appear in the style set");
        }
    }

    @Test
    void astOnlyFlowRulesAreInStyleSet() {
        // The 7 "flow" rules that are pure AST and now
        // live in this set.
        Set<String> astFlow = Set.of(
                "MisraCpp_0_1_1",
                "MisraCpp_4_6_1",
                "MisraCpp_8_2_10",
                "MisraCpp_9_6_5",
                "MisraCpp_25_5_3",
                "MisraCpp_28_6_3",
                "MisraCpp_30_0_2");
        Set<String> styleIds = new HashSet<>(ruleSet.ruleIds());
        for (String id : astFlow) {
            assertTrue(styleIds.contains(id),
                    "AST-only flow rule " + id
                            + " should appear in the style set");
        }
    }

    @Test
    void semanticIdsAreUnique() {
        // Each semantic id should appear at most once in
        // the rule set (no duplicate entries).
        Set<String> semIds = new HashSet<>(ruleSet.semanticIds());
        assertEquals(175, semIds.size(),
                "expected 175 distinct semantic ids, got "
                        + semIds.size());
    }
}
