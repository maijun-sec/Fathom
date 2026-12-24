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
package io.github.maijunsec.fathom.dfa.misra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R307: the MISRA C++:2023 data-flow rules, as rules a registry can
 * hold.
 *
 * <p>A rule that is not in the registry has no id, and a rule without
 * an id cannot be named on the command line, cannot be suppressed by
 * name, and cannot be resolved back from a finding. This gate pins
 * the registry side of that: the rules have stable ids, they are off
 * by default, and they name the section they cover.</p>
 *
 * <p>It uses the API this round added, so it only compiles against
 * the new engine; the behaviour it pins is pinned by
 * {@link MisraFlowRuleWiringTest}, which compiles against both.</p>
 */
class MisraFlowRuleRegistryTest {

    private static final MisraCpp2023FlowRules RULES =
            new MisraCpp2023FlowRules();

    @Test
    void everyFlowRuleIsReachableFromItsOwnKey() {
        for (String key : RULES.ruleKeys()) {
            Checker c = RULES.checkerFor(key);
            assertNotNull(c, "no rule for the key " + key);
            assertNotNull(MisraCpp2023FlowRules.classFor(key),
                    "no class for the key " + key);
            assertEquals(c.getClass(),
                    MisraCpp2023FlowRules.classFor(key),
                    "the key names two different classes for the key " + key);
        }
    }

    @Test
    void everyConfiguredRuleHasAClass() {
        for (MisraFlowRuleConfig.Definition d : RULES.config().definitions()) {
            assertNotNull(MisraCpp2023FlowRules.classFor(d.key),
                    "the rule " + d.key + " has no class, so the scan "
                            + "runner cannot instantiate it");
        }
    }

    @Test
    void theProfileReplacesTheBuiltInRulesItStandsFor() {
        var base = DefaultCheckerRegistry.all();
        var replaced = RULES.replacedCheckerIds(base);
        assertEquals(3, replaced.size(),
                "expected three built-in rules to be replaced, got "
                        + replaced);
        for (String id : replaced) {
            assertNotNull(base.byId(id), "the base does not carry " + id);
            assertTrue(RULES.profile(base).byId(id) == null,
                    "the built-in rule " + id + " must not run beside its "
                            + "MISRA version");
        }
    }

    @Test
    void everyFlowRuleHasARegistryEntry() {
        List<io.github.maijunsec.fathom.dfa.rule.RuleDef> defs = RULES.ruleDefs();
        assertEquals(RULES.size(), defs.size(),
                "every rule needs a registry entry");
        for (io.github.maijunsec.fathom.dfa.rule.RuleDef def : defs) {
            assertTrue(def.id().name().startsWith("MISRACPP_"),
                    "unexpected rule name: " + def.id().name());
            assertTrue(def.description().contains("MISRA"),
                    "unexpected description: " + def.description());
            assertTrue(def.tags().stream()
                            .anyMatch(t -> t.startsWith("misra-cpp-2023:")),
                    "the rule does not name the section it covers: "
                            + def.tags());
            assertFalse(def.enabled(),
                    "the MISRA rules are off by default");
        }
    }

    @Test
    void theRegistryEntryNamesTheClassTheRunnerInstantiates() throws Exception {
        for (io.github.maijunsec.fathom.dfa.rule.RuleDef def : RULES.ruleDefs()) {
            assertNotNull(Class.forName(def.javaClass()),
                    "the rule " + def.id().name() + " names a class that "
                            + "does not exist: " + def.javaClass());
            assertNotNull(Class.forName(def.javaClass())
                            .getDeclaredConstructor(),
                    "the rule " + def.id().name() + " names a class the "
                            + "runner cannot instantiate");
        }
    }
}
