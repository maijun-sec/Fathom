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
package io.github.maijunsec.fathom.style.misra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.rules.RuleStandardsRegistry;
import io.github.maijunsec.fathom.style.ast.AstChecker;

/**
 * Tests for the MISRA C++:2023 view of the AST rule set.
 *
 * <p>The rule set is standards-neutral: a rule's source never names a
 * standard, and the standards it belongs to are resolved from the external
 * mapping at run time. This class checks that view - in particular that the
 * section a rule is attributed to is the section the standard actually has for
 * that defect.</p>
 */
class MisraCpp2023StyleRuleSetTest {

    private static MisraCpp2023StyleRuleSet ruleSet;

    @BeforeAll
    static void load() {
        ruleSet = new MisraCpp2023StyleRuleSet();
    }

    @Test
    void theRuleSetLoads() {
        assertNotNull(ruleSet);
        assertTrue(ruleSet.size() > 300,
                "the AST rule set must hold the whole catalogue, got "
                        + ruleSet.size());
        assertEquals(ruleSet.size(), ruleSet.checkers().size(),
                "the checker count must match the rule count");
    }

    @Test
    void everyRuleIdIsUniqueAndContentDerived() {
        Set<String> seen = new HashSet<>();
        for (AstChecker c : ruleSet.checkers()) {
            assertTrue(c.ruleId().matches("[a-z][a-z0-9-]*"),
                    "a rule id must be kebab-case: " + c.ruleId());
            assertTrue(seen.add(c.ruleId()),
                    "duplicate rule id: " + c.ruleId());
        }
    }

    @Test
    void everyRuleDeclaresWhatItNeeds() {
        for (AstChecker c : ruleSet.checkers()) {
            assertNotNull(c.ruleName());
            assertFalse(c.ruleName().isBlank(),
                    "rule " + c.ruleId() + " has no name");
            assertFalse(c.nodeTypes().isEmpty(),
                    "rule " + c.ruleId() + " declares no node types, so it "
                            + "can never fire");
        }
    }

    @Test
    void theMisraSectionOfAKnownRuleIsTheStandardSection() {
        // Each anchor was checked against the section title in the standard.
        assertEquals("5.13.3", ruleSet.misraSectionFor("octal-constant"));
        assertEquals("12.3.1", ruleSet.misraSectionFor("union"));
        assertEquals("14.1.1", ruleSet.misraSectionFor("public-data-member"));
        assertEquals("8.2.10", ruleSet.misraSectionFor("no-recursion"));
        assertEquals("9.6.5", ruleSet.misraSectionFor("missing-return"));
        assertEquals("19.2.1", ruleSet.misraSectionFor("include-guard-missing"));
        assertEquals("0.1.2", ruleSet.misraSectionFor("return-value-unused"));
    }

    @Test
    void everyRuleThatClaimsASectionResolvesToOne() {
        int withSection = 0;
        for (AstChecker c : ruleSet.checkers()) {
            String section = ruleSet.misraSectionFor(c.ruleId());
            if (section.isEmpty()) continue;
            withSection++;
            assertTrue(section.matches("\\d+\\.\\d+\\.\\d+"),
                    "the section of " + c.ruleId() + " is not a section number: "
                            + section);
        }
        assertTrue(withSection > 100,
                "most rules should resolve to a MISRA C++ section, got "
                        + withSection);
    }

    @Test
    void theRulesForASectionAreTheOnesThatCoverIt() {
        List<String> rules = ruleSet.rulesForSection("5.13.3");
        assertTrue(rules.contains("octal-constant"),
                "5.13.3 is the octal constant rule");
    }

    @Test
    void theStandardsRegistryGivesEveryRuleAtLeastOneStandard() {
        RuleStandardsRegistry registry =
                RuleStandardsRegistry.loadFromResource("/ast-standards.properties");
        assertFalse(registry.ruleIds().isEmpty(),
                "the standards registry must load");
        for (AstChecker c : ruleSet.checkers()) {
            assertFalse(registry.standardsFor(c.ruleId()).isEmpty(),
                    "rule " + c.ruleId() + " carries no standard");
        }
    }

    @Test
    void theMappingsCoverTheWholeCatalogue() {
        Map<String, String> mappings = ruleSet.mappings();
        assertEquals(ruleSet.size(), mappings.size(),
                "every rule must have a mapping entry");
        for (Map.Entry<String, String> e : mappings.entrySet()) {
            assertNotNull(e.getKey());
            assertNotNull(e.getValue());
        }
    }
}
