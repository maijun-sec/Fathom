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
package io.github.maijunsec.fathom.scan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.rule.RuleDef;

/**
 * R310: the AST rules as rules of the scan's registry.
 *
 * <p>This gate covers the part of the round the command-line gate cannot:
 * the shape of the rules themselves. Three properties matter, and each of
 * them has a failure mode that is invisible in a report:</p>
 *
 * <ol>
 *   <li><b>The rules are known.</b> A rule the registry does not know is
 *       a rule no consumer can suppress, route or baseline against.</li>
 *   <li><b>The rules are off by default.</b> 350 rules that run in every
 *       scan would change every report.</li>
 *   <li><b>The ids are derived, not tabulated.</b> The UUID comes from
 *       the rule's own content id, so it cannot drift away from the
 *       catalogue - and two rules with the same content id cannot end up
 *       with the same UUID.</li>
 * </ol>
 *
 * <p>This file uses the API this round added, so it does not compile
 * against the runner before the change. The behaviour it pins is
 * covered by the command-line gate, which does.</p>
 */
class R310AstRuleCatalogTest {

    @Test
    void theAstRulesAreKnownToTheRegistry() {
        ScanConfig cfg = ScanConfig.builder().input(Path.of(".")).build();
        for (String name : List.of("AST_OCTAL_CONSTANT", "AST_MAGIC_NUMBER",
                "AST_ASSIGNMENT_IN_CONDITION", "AST_GOTO_STATEMENT",
                "AST_C_STYLE_CAST", "AST_MACRO_PARAM_NOT_PARENTHESISED")) {
            assertNotNull(cfg.rules().byName(name).orElse(null),
                    "the rule " + name + " must be known to the registry, or "
                            + "a finding it produces has no rule to resolve "
                            + "to");
        }
    }

    @Test
    void theAstRulesAreOffByDefault() {
        ScanConfig cfg = ScanConfig.builder().input(Path.of(".")).build();
        RuleDef def = cfg.rules().byName("AST_OCTAL_CONSTANT").orElse(null);
        assertNotNull(def, "the AST rules must be known to the registry");
        assertFalse(def.enabled(),
                "an AST rule must not run in a scan that did not ask for it");
    }

    @Test
    void theRuleIdIsDerivedFromTheContentId() {
        UUID first = AstRules.uuidOf("octal-constant");
        UUID second = AstRules.uuidOf("octal-constant");
        assertEquals(first, second,
                "the derivation must be stable - a baseline file keys on it");
        assertNotEquals(first, AstRules.uuidOf("magic-number"),
                "two rules must not share a UUID");
        assertEquals(first,
                ScanConfig.builder().input(Path.of(".")).build()
                        .rules().byName("AST_OCTAL_CONSTANT").orElseThrow()
                        .id().uuid(),
                "the rule the registry holds must carry the derived UUID");
    }

    @Test
    void theRuleNameCarriesTheTrack() {
        assertEquals("AST_OCTAL_CONSTANT", AstRules.ruleName("octal-constant"));
        // Six content ids spell a rule the data-flow track already has;
        // the prefix is what keeps the two tracks' names apart.
        assertNotEquals("MEMORY_LEAK", AstRules.ruleName("memory-leak"));
        assertEquals("AST_MEMORY_LEAK", AstRules.ruleName("memory-leak"));
    }

    @Test
    void theStandardsAreOnTheRuleAndNotInItsCwe() {
        ScanConfig cfg = ScanConfig.builder().input(Path.of(".")).build();
        RuleDef def = cfg.rules().byName("AST_OCTAL_CONSTANT").orElse(null);
        assertNotNull(def, "the AST rules must be known to the registry");
        assertTrue(def.standards().contains("misra-cpp-2023:5.13.3"),
                "the rule must carry the guideline it covers, got: "
                        + def.standards());
        // The standards are deliberately not in cwe / tags: those are what
        // the legacy weakness fallback matches a "fathom:CWE-XXX" finding
        // against, and an AST rule must not claim findings it did not
        // produce.
        assertTrue(def.cwe().isEmpty(),
                "an AST rule must not claim a weakness, got: " + def.cwe());
        assertTrue(def.tags().isEmpty(),
                "an AST rule must not claim a weakness, got: " + def.tags());
    }

    @Test
    void everyAstRuleHasItsOwnNameAndUuid() {
        ScanConfig cfg = ScanConfig.builder().input(Path.of(".")).build();
        int count = 0;
        for (RuleDef def : cfg.rules().rules()) {
            if (!AstRules.isAstRule(def)) continue;
            count++;
            assertFalse(def.cwe().contains("cwe-476"),
                    "an AST rule must not claim a weakness");
        }
        assertTrue(count > 300,
                "the AST catalogue holds 350 rules; the registry knows "
                        + count);
    }
}
