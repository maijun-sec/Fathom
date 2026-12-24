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
package io.github.maijunsec.fathom.style;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.rules.RuleStandardsRegistry;
import io.github.maijunsec.fathom.rules.StandardRef;
import io.github.maijunsec.fathom.style.ast.AstCheckerRegistry;

/**
 * The standards-mapping gate.
 *
 * <p>The rule implementations say <em>what</em> they detect; the standards
 * mapping says <em>which document</em> classifies it. The two are separate
 * on purpose, but nothing but this test connects them, so a mapping that no
 * longer parses - or that silently loses a rule - is invisible.</p>
 *
 * <p>The mapping file is written in the registry's structured form
 * ({@code standard <rule-id> { ... }}) because a standard id may itself
 * contain a dot: {@code juliet-c-cpp-v1.3}. The flat form splits the key at
 * the <em>last</em> dot, which turns that id into a rule id ending in
 * {@code .juliet-c-cpp-v1} plus a standard named {@code 3}. These tests
 * pin that down.</p>
 */
class AstStandardsMappingTest {

    private static final String STANDARDS_RESOURCE = "/ast-standards.properties";

    private static RuleStandardsRegistry registry() {
        RuleStandardsRegistry r =
                RuleStandardsRegistry.loadFromResource(STANDARDS_RESOURCE);
        assertFalse(r.ruleIds().isEmpty(),
                "the AST standards mapping did not load - " + STANDARDS_RESOURCE);
        return r;
    }

    private static List<String> catalogueRuleIds() throws IOException {
        List<String> ids = new ArrayList<>();
        try (InputStream in = AstStandardsMappingTest.class
                .getResourceAsStream(AstCheckerRegistry.CATALOGUE_RESOURCE)) {
            assertTrue(in != null, "the rule catalogue resource must be on the classpath");
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    String[] parts = line.split("\t");
                    if (parts.length < 3) continue;
                    ids.add(parts[0]);
                }
            }
        }
        return ids;
    }

    @Test
    void everyCatalogueRuleIsMappedToAtLeastOneStandard() throws IOException {
        RuleStandardsRegistry registry = registry();
        List<String> missing = new ArrayList<>();
        for (String ruleId : catalogueRuleIds()) {
            if (registry.standardsFor(ruleId).isEmpty()) missing.add(ruleId);
        }
        assertTrue(missing.isEmpty(),
                "rules with no standard mapping: " + missing);
    }

    @Test
    void theMappingHoldsNoMisSplitRuleIds() {
        // The signature of the flat-form mis-parse: the rule id keeps the
        // standard prefix and the standard becomes the trailing number.
        for (String ruleId : registry().ruleIds()) {
            assertFalse(ruleId.endsWith(".juliet-c-cpp-v1"),
                    "rule id " + ruleId + " looks like a mis-split flat-form key");
            assertFalse(ruleId.contains("."),
                    "rule id " + ruleId + " must not contain a dot");
        }
    }

    @Test
    void everyRuleCarriesItsCwe() {
        for (String ruleId : registry().ruleIds()) {
            boolean hasCwe = false;
            for (StandardRef ref : registry().standardsFor(ruleId)) {
                if ("cwe".equals(ref.id())) hasCwe = true;
            }
            assertTrue(hasCwe, "rule " + ruleId + " carries no CWE");
        }
    }

    @Test
    void aDottedStandardIdSurvivesTheRoundTrip() {
        List<StandardRef> refs = registry().standardsFor("signed-unsigned-mismatch");
        Set<String> juliet = new LinkedHashSet<>();
        for (StandardRef ref : refs) {
            if ("juliet-c-cpp-v1.3".equals(ref.id())) {
                juliet.add(ref.section());
            }
        }
        assertEquals(Set.of("195", "196"), juliet,
                "the Juliet families of signed-unsigned-mismatch must survive parsing");
    }

    @Test
    void aRuleCanCarryTwoSectionsOfTheSameStandard() {
        Set<String> sections = new LinkedHashSet<>();
        for (StandardRef ref : registry().standardsFor("unused-type")) {
            if ("misra-c-2012".equals(ref.id())) sections.add(ref.section());
        }
        assertEquals(Set.of("R.2.3", "R.2.4"), sections,
                "unused-type covers two MISRA C:2012 sections");
    }

    @Test
    void theMisraCppSectionsMatchTheStandard() {
        // Anchors: each of these was checked against the section title in
        // the standard itself. The repository's older rule-id mapping file
        // disagrees with all four - it pointed `union` at 6.5.1 and
        // `public-data-member` at 12.2.1, neither of which is the rule the
        // standard has for those defects.
        assertSection("octal-constant", "5.13.3");
        assertSection("union", "12.3.1");
        assertSection("public-data-member", "14.1.1");
        assertSection("no-recursion", "8.2.10");
        assertSection("local-var-hiding", "6.4.1");
        assertSection("missing-return", "9.6.5");
        assertSection("commented-out-code", "5.7.2");
        assertSection("use-after-free", "6.8.1");
    }

    private static void assertSection(String ruleId, String expected) {
        List<String> found = new ArrayList<>();
        for (StandardRef ref : registry().standardsFor(ruleId)) {
            if ("misra-cpp-2023".equals(ref.id())) found.add(ref.section());
        }
        assertTrue(found.contains(expected),
                "rule " + ruleId + " should cover MISRA C++:2023 section "
                        + expected + ", but the mapping says " + found);
    }

    @Test
    void theMisraCpp2008SectionsUseTheDashForm() {
        for (String ruleId : registry().ruleIds()) {
            for (StandardRef ref : registry().standardsFor(ruleId)) {
                if (!"misra-cpp-2008".equals(ref.id())) continue;
                assertTrue(ref.section().indexOf('.') < 0,
                        "the 2008 section of " + ruleId + " must use dashes: "
                                + ref.section());
            }
        }
    }
}
