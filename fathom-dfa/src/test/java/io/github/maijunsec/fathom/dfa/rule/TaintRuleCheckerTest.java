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
package io.github.maijunsec.fathom.dfa.rule;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.rules.RuleType;

/**
 * Unit tests for {@link TaintRuleChecker} family-key
 * resolution. The per-rule checker must:
 * <ol>
 *   <li>honour the rule's own {@code sources} / {@code sinks}
 *       / {@code sanitizers} when those are non-empty;</li>
 *   <li>fall back to the {@link RuleType}-driven defaults
 *       when a field is empty;</li>
 *   <li>register the resulting family under a per-rule
 *       key (so two rules with the same type don't
 *       clobber each other's sets).</li>
 * </ol>
 */
class TaintRuleCheckerTest {

    private final SinkFamilyRegistry registry = SinkFamilyRegistry.defaults();

    @Test
    void ruleSourcesOverrideDefaults() {
        Set<String> ruleSources = new LinkedHashSet<>(Set.of("myInput"));
        Set<String> ruleSinks = new LinkedHashSet<>(Set.of("mySink"));
        TaintRuleChecker c = new TaintRuleChecker(
                "MyTestRule", "MyTestRule",
                RuleType.COMMAND_INJECTION,
                Finding.Severity.HIGH, "CWE-78",
                ruleSources, ruleSinks, Set.of());
        assertEquals("MyTestRule", c.id());
        assertSame(Finding.Severity.HIGH, c.defaultSeverity());
        assertSame(RuleType.COMMAND_INJECTION, c.ruleType());
        Set<String> sources = registry.family("rule:MyTestRule:sources");
        Set<String> sinks = registry.family("rule:MyTestRule:sinks");
        assertTrue(sources.contains("myInput"));
        assertTrue(sinks.contains("mySink"));
    }

    @Test
    void emptySinksFallBackToTypeDefaults() {
        TaintRuleChecker c = new TaintRuleChecker(
                "AutoSinkRule", "AutoSinkRule",
                RuleType.COMMAND_INJECTION,
                Finding.Severity.HIGH, null,
                Set.of("userInput"), Set.of(), Set.of());
        assertNotNull(c);
        // The default command.sinks list contains `system`.
        Set<String> sinks = registry.family("rule:AutoSinkRule:sinks");
        assertTrue(sinks.contains("system"),
                "expected 'system' in default command.sinks family: " + sinks);
    }

    @Test
    void typeDefaultsForAllRuleTypes() {
        // Each RuleType has its own family key. The mapping
        // must be stable (and not nullable) for every
        // supported type.
        for (RuleType t : RuleType.values()) {
            if (t == RuleType.NONE) continue;
            TaintRuleChecker.FamilyKeys keys =
                    TaintRuleChecker.defaultFamilyKeys(t);
            assertNotNull(keys);
            assertNotNull(keys.sources);
            assertNotNull(keys.sinks);
            assertNotNull(keys.sanitizers);
        }
    }

    @Test
    void flowRuleCheckerHonoursThroughAndWithout() {
        FlowRuleChecker c = new FlowRuleChecker(
                "TestFlow", "TestFlow",
                RuleType.SQL_INJECTION,
                Finding.Severity.HIGH, "CWE-89",
                Set.of("a"), Set.of("executeQuery"), Set.of(),
                Set.of("strcpy", "sprintf"),
                Set.of("realpath"),
                "parameterised",
                16);
        assertEquals("TestFlow", c.id());
        assertEquals("parameterised", c.guard());
        assertEquals(16, c.maxPathLength());
        Set<String> through = registry.family("rule:TestFlow:through");
        assertTrue(through.contains("strcpy"));
        Set<String> without = registry.family("rule:TestFlow:without");
        assertTrue(without.contains("realpath"));
    }
}
